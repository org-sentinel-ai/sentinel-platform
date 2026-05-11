"""Verdict model returned by the SLM classifier."""
from __future__ import annotations

from pydantic import BaseModel, Field


class Verdict(BaseModel):
    """Tier-1 classification result."""

    score: float = Field(..., ge=0.0, le=1.0, description="Maliciousness score")
    label: str = Field(..., description="One of BENIGN, UNCERTAIN, SUSPICIOUS")
    latency_ms: float = Field(..., ge=0.0, description="End-to-end inference latency")
