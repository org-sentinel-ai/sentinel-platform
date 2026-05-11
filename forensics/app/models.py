"""Pydantic models used across the forensics service.

These types are the contract Tier-2 LLMs are constrained to emit.
Schema validation failures trigger a corrective retry (see ``llm.py``).
"""
from __future__ import annotations
from typing import List, Optional
from pydantic import BaseModel, Field


class GeminiVerification(BaseModel):
    """Cross-check result from Gemini Pro 2.x on critical incidents."""
    agrees_with_root_cause: bool
    agrees_with_severity: bool
    additional_observations: str
    severity: str


class TelemetryEvent(BaseModel):
    """A single eBPF observation forwarded by the agent."""
    event_id: str
    timestamp: str
    service_name: str
    namespace: str = "default"
    pod_name: Optional[str] = None
    package_name: str
    package_version: str
    syscall_name: str
    dst_ip: Optional[str] = None
    dst_port: Optional[int] = None
    severity: str = "MEDIUM"


class AlertEnvelope(BaseModel):
    """Full alert payload sent by the control plane to forensics."""
    alert_id: str
    tenant_id: str = "default"
    severity: str
    summary: Optional[str] = None
    blast_radius: Optional[str] = None
    events: List[TelemetryEvent] = Field(default_factory=list)


class PostMortem(BaseModel):
    """Markdown post-mortem rendered by Claude."""
    executive_summary: str
    timeline: List[dict]
    root_cause: str
    remediation: str
    references: List[str] = Field(default_factory=list)
    cross_check: Optional[GeminiVerification] = None


class SafePinPatch(BaseModel):
    """Information needed by safe-pin-bot to open a PR."""
    ecosystem: str
    offending_package: str
    offending_version: str
    safe_version: str
    rationale: str


class SlackBlock(BaseModel):
    """Loose Slack Block Kit block (rendered by control-plane/slack)."""
    type: str
    text: Optional[dict] = None
    fields: Optional[List[dict]] = None
    accessory: Optional[dict] = None
    elements: Optional[List[dict]] = None


class SlackCard(BaseModel):
    """Block-Kit payload to be POSTed to a Slack webhook."""
    text: str
    severity: str
    blocks: List[SlackBlock] = Field(default_factory=list)


class ForensicsResponse(BaseModel):
    """Full response shape returned by /v1/incidents."""
    post_mortem_md: str
    safe_pin_patch: SafePinPatch
    slack_card: SlackCard
    cross_check: Optional[GeminiVerification] = None


class ReportPdfRequest(BaseModel):
    """Request body for server-side incident-report PDF generation.

    Mirrors the data shape that ``dashboard/lib/pdf.ts`` builds today
    (markdown for summary + post-mortem, an SVG blob for blast radius).
    Kept intentionally simple so the dashboard can stringify whatever it
    already has rather than reshaping its internal IncidentReport.
    """
    title: str = "Sentinel Incident Report"
    alert_id: str
    severity: str = "MEDIUM"
    summary_md: str
    post_mortem_md: Optional[str] = None
    blast_radius_svg: Optional[str] = None
    generated_at: str
