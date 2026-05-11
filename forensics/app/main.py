"""Sentinel Forensics — Tier-2 LLM service.

Endpoints
---------
GET  /healthz           -- liveness probe.
POST /v1/incidents      -- main entry; takes an alert envelope, returns
                           {post_mortem_md, safe_pin_patch, slack_card}.
POST /v1/anonymize      -- expose the anonymiser standalone for debugging.
POST /v1/reports/pdf    -- optional, high-fidelity server-side PDF render
                           of an incident report (WeasyPrint).
"""
from __future__ import annotations

import logging
from fastapi import FastAPI, HTTPException, Response

from .anonymizer import anonymize_envelope
from .audit import AuditLog
from .cost import CostTracker
from .llm import ForensicsLLM
from .models import AlertEnvelope, ForensicsResponse, ReportPdfRequest
from . import reports

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

app = FastAPI(title="Sentinel Forensics", version="0.1.0")

_audit = AuditLog()
_cost = CostTracker()
_llm = ForensicsLLM(cost=_cost, audit=_audit)


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.post("/v1/anonymize")
def anonymize(envelope: AlertEnvelope):
    return anonymize_envelope(envelope.model_dump())


@app.post("/v1/incidents", response_model=ForensicsResponse)
def create_incident(envelope: AlertEnvelope):
    """Main forensic flow.

    1. Anonymise the payload.
    2. Hand it to Claude (or the deterministic template fallback).
    3. Return the structured response for the control plane to store.
    """
    raw = envelope.model_dump()
    tenant_id = raw.pop("tenant_id", "default")
    scrubbed = anonymize_envelope(raw)
    try:
        return _llm.analyse(tenant_id=tenant_id, anonymised_envelope=scrubbed)
    except Exception as e:
        logging.exception("forensics flow failed")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/v1/reports/pdf")
def render_report_pdf(req: ReportPdfRequest):
    """Server-side incident-report PDF (WeasyPrint).

    Returns a binary PDF with ``Content-Disposition: attachment``. If
    WeasyPrint's native deps (Pango/Cairo) are unavailable in this
    environment, responds 503 with the import-time error so the caller
    can fall back to the client-side renderer.
    """
    if not reports.weasyprint_available:
        raise HTTPException(
            status_code=503,
            detail=(
                "Server-side PDF generation is not enabled in this build. "
                f"Reason: {reports.weasyprint_unavailable_reason()}"
            ),
        )
    try:
        pdf_bytes = reports.render_report_pdf(req)
    except Exception as e:
        logging.exception("PDF render failed")
        raise HTTPException(status_code=500, detail=str(e))
    filename = f"sentinel-{req.alert_id}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
