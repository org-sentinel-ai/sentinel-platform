"""Tests for the server-side incident-report PDF endpoint.

WeasyPrint needs Pango/Cairo native libraries. If those are missing in
the local environment, the import in ``app.reports`` swallows the error
and sets ``weasyprint_available = False``. In that case we skip — we
deliberately do **not** fake a passing test, per the implementation spec.
"""
from __future__ import annotations

import os

import pytest

os.environ.setdefault("ANONYMIZER_HMAC_KEY", "unittest-key")

from fastapi.testclient import TestClient  # noqa: E402

from app import reports as reports_mod  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture()
def client():
    return TestClient(app)


_FIXTURE = {
    "title": "IMDS Credential Exfiltration",
    "alert_id": "alrt-test-001",
    "severity": "CRITICAL",
    "summary_md": (
        "The package **leftpad@9.9.9** attempted to reach the EC2 IMDS "
        "endpoint from the `payments` service.\n\n"
        "- Source: `payments` pod\n"
        "- Destination: `169.254.169.254:80`\n"
    ),
    "post_mortem_md": (
        "## Root cause\n\n"
        "A transitive dependency was bumped to a malicious version that "
        "introduced an `http.get('http://169.254.169.254/...')` call.\n\n"
        "## Remediation\n\n"
        "Pin to `leftpad@9.9.8` (safe version) via the Safe-Pin bot.\n"
    ),
    "blast_radius_svg": (
        '<svg xmlns="http://www.w3.org/2000/svg" width="120" height="40">'
        '<rect width="120" height="40" fill="#e2e8f0"/>'
        '<text x="10" y="25" font-size="12">payments -> imds</text>'
        "</svg>"
    ),
    "generated_at": "2026-05-11T12:34:56Z",
}


def test_pdf_endpoint_returns_pdf_or_503(client):
    """End-to-end: post a fixture, expect a real PDF or a clean 503."""
    if not reports_mod.weasyprint_available:
        pytest.skip(
            "weasyprint not installed or native deps (Pango/Cairo) missing: "
            f"{reports_mod.weasyprint_unavailable_reason()}"
        )

    r = client.post("/v1/reports/pdf", json=_FIXTURE)
    assert r.status_code == 200, r.text
    assert r.headers["content-type"] == "application/pdf"
    assert r.headers["content-disposition"].startswith("attachment;")
    assert "sentinel-alrt-test-001.pdf" in r.headers["content-disposition"]
    # PDFs always start with the "%PDF" magic.
    assert r.content[:4] == b"%PDF", "response body is not a PDF"


def test_pdf_endpoint_503_when_weasyprint_missing(client, monkeypatch):
    """If WeasyPrint is absent we must return 503, not 500."""
    monkeypatch.setattr(reports_mod, "weasyprint_available", False)
    monkeypatch.setattr(
        reports_mod,
        "weasyprint_unavailable_reason",
        lambda: "ImportError: forced for test",
    )
    r = client.post("/v1/reports/pdf", json=_FIXTURE)
    assert r.status_code == 503
    assert "Server-side PDF generation is not enabled" in r.json()["detail"]


def test_render_html_smoke():
    """The Jinja template should produce a non-empty HTML doc."""
    if reports_mod._env is None:
        pytest.skip(
            "jinja2/markdown-it-py not installed: "
            f"{reports_mod._render_import_error}"
        )

    from app.models import ReportPdfRequest

    html = reports_mod.render_report_html(ReportPdfRequest(**_FIXTURE))
    assert "<html" in html.lower()
    assert "alrt-test-001" in html
    assert "CRITICAL" in html
    # Markdown was rendered to HTML — we should see a <p> or <strong>.
    assert "<strong>leftpad" in html or "<p>" in html
