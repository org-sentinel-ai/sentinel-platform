"""Server-side incident-report PDF generation.

This module is **optional**. The dashboard's client-side html2canvas + jsPDF
path remains the default; this is a higher-fidelity alternative producing
real text selection, vector graphics, and proper fonts for archival use.

WeasyPrint depends on Pango/Cairo native libraries. When those are absent
(e.g. a slim Python image without the right ``apt-get`` packages), import
of ``weasyprint`` will raise at module load. We tolerate that by deferring
the import and exposing :data:`weasyprint_available` so :mod:`app.main`
can register a 503 stub instead of crashing the whole service.
"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

from .models import ReportPdfRequest

_log = logging.getLogger(__name__)

# Resolve the templates dir relative to this file so it works whether the
# service is run from the repo root or from the docker image's /app.
_TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "templates"

# Defer ALL optional render deps (jinja2, markdown-it-py, weasyprint) so the
# forensics service still imports cleanly on a host that hasn't `pip install`-ed
# the report-rendering requirements yet. The route registers either way and
# returns 503 when any required dep is missing.
_env = None
_md = None
_WeasyHTML = None
weasyprint_available = False
_weasy_import_error: Optional[str] = None
_render_import_error: Optional[str] = None

try:  # pragma: no cover - import guard exercised only in environments w/o libs
    from jinja2 import Environment, FileSystemLoader, select_autoescape
    from markdown_it import MarkdownIt

    _env = Environment(
        loader=FileSystemLoader(str(_TEMPLATE_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    _md = MarkdownIt("commonmark", {"html": False, "linkify": True, "typographer": True})
except Exception as exc:  # noqa: BLE001
    _render_import_error = f"{type(exc).__name__}: {exc}"
    _log.warning(
        "jinja2/markdown-it-py unavailable — /v1/reports/pdf will respond 503. Reason: %s",
        _render_import_error,
    )

try:  # pragma: no cover - import guard exercised only in environments w/o libs
    from weasyprint import HTML as _WeasyHTML  # type: ignore

    weasyprint_available = True
except Exception as exc:  # noqa: BLE001 - we want to swallow OSError too
    _WeasyHTML = None  # type: ignore[assignment]
    weasyprint_available = False
    _weasy_import_error = f"{type(exc).__name__}: {exc}"
    _log.warning(
        "WeasyPrint unavailable — /v1/reports/pdf will respond 503. Reason: %s",
        _weasy_import_error,
    )


def render_markdown(md: str) -> str:
    """Render markdown to safe HTML using markdown-it-py."""
    if _md is None:
        raise RuntimeError(
            "markdown-it-py / jinja2 is not available in this environment: "
            f"{_render_import_error}"
        )
    return _md.render(md or "")


def render_report_html(req: ReportPdfRequest) -> str:
    """Render the Jinja2 HTML template for a single incident report."""
    if _env is None:
        raise RuntimeError(
            "jinja2 is not available in this environment: "
            f"{_render_import_error}"
        )
    template = _env.get_template("report.html")
    return template.render(
        title=req.title,
        alert_id=req.alert_id,
        severity=(req.severity or "MEDIUM").upper(),
        generated_at=req.generated_at,
        summary_html=render_markdown(req.summary_md),
        post_mortem_html=render_markdown(req.post_mortem_md) if req.post_mortem_md else None,
        blast_radius_svg=req.blast_radius_svg,
    )


def render_report_pdf(req: ReportPdfRequest) -> bytes:
    """Render the report to PDF bytes. Raises if WeasyPrint is unavailable."""
    if not weasyprint_available or _WeasyHTML is None:
        raise RuntimeError(
            "weasyprint is not available in this environment: "
            f"{_weasy_import_error}"
        )
    html = render_report_html(req)
    # base_url enables relative asset resolution if we ever bundle images.
    return _WeasyHTML(string=html, base_url=str(_TEMPLATE_DIR)).write_pdf()


def weasyprint_unavailable_reason() -> Optional[str]:
    """Public helper used by /v1/reports/pdf to return a clear 503 detail."""
    return _weasy_import_error
