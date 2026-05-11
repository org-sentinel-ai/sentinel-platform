"""Sentinel Tier-1 SLM inference service.

Endpoints
---------
GET  /healthz     -- liveness probe; returns {status, model_type}.
POST /v1/classify -- main entry; takes feature dict, returns Verdict.
"""
from __future__ import annotations

import logging
import os
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from internal.model import ModelManager
from internal.verdict import Verdict

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)

app = FastAPI(title="Sentinel Tier-1 SLM", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialise on first request so that import-time failures do not crash
# the ASGI worker before uvicorn can report them.
_model_manager: ModelManager | None = None


def _manager() -> ModelManager:
    global _model_manager
    if _model_manager is None:
        _model_manager = ModelManager()
    return _model_manager


@app.get("/healthz")
def healthz() -> dict[str, Any]:
    mgr = _manager()
    return {
        "status": "ok",
        "model_type": "stub" if mgr.using_stub else "onnx",
        "model_id": os.getenv("SLM_MODEL_ID", "distilbert-base-uncased-finetuned-sst-2-english"),
    }


@app.post("/v1/classify", response_model=Verdict)
def classify(features: dict[str, Any]) -> Verdict:
    """Return a Tier-1 verdict for the supplied feature vector.

    Expected keys (all optional):
        freshness_days   : int
        struct_hash      : str
        dst_class        : str   -- e.g. metadata, private, public
        syscall_trigram  : str   -- e.g. open-read-connect
    """
    try:
        return _manager().classify(features)
    except Exception as exc:
        logging.exception("classification failed")
        raise HTTPException(status_code=500, detail=str(exc))
