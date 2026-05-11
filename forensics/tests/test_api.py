"""End-to-end smoke test for the FastAPI surface.

We patch the global ForensicsLLM to a stub before importing the app so
no network calls happen.
"""
import os
import sys
import json

import pytest

os.environ.setdefault("ANONYMIZER_HMAC_KEY", "unittest-key")

# Patch ForensicsLLM.analyse before app import so the singleton uses the
# template-fallback path.
from app import llm as llm_mod  # noqa: E402

_real_analyse = llm_mod.ForensicsLLM.analyse


def _stub_analyse(self, *, tenant_id, anonymised_envelope):
    return llm_mod.ForensicsLLM._template_response(anonymised_envelope)


llm_mod.ForensicsLLM.analyse = _stub_analyse

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture()
def client():
    return TestClient(app)


def teardown_module(_):
    llm_mod.ForensicsLLM.analyse = _real_analyse


def test_healthz(client):
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_incidents_returns_full_shape(client):
    payload = {
        "alert_id": "alrt-1",
        "tenant_id": "t1",
        "severity": "CRITICAL",
        "events": [{
            "event_id": "e1",
            "timestamp": "2026-05-11T00:00:00Z",
            "service_name": "payments",
            "package_name": "leftpad",
            "package_version": "9.9.9",
            "syscall_name": "tcp_connect",
            "dst_ip": "169.254.169.254",
            "dst_port": 80,
            "severity": "CRITICAL",
        }],
    }
    r = client.post("/v1/incidents", json=payload)
    assert r.status_code == 200, r.text
    body = r.json()
    assert "post_mortem_md" in body
    assert "safe_pin_patch" in body
    assert "slack_card" in body
    assert body["slack_card"]["severity"] == "CRITICAL"
    # IMDS IP should be replaced by the canonical token.
    assert "169.254" not in json.dumps(body)


def test_anonymize_endpoint(client):
    payload = {
        "alert_id": "alrt-1",
        "tenant_id": "t1",
        "severity": "CRITICAL",
        "events": [{
            "event_id": "e1",
            "timestamp": "2026-05-11T00:00:00Z",
            "service_name": "payments",
            "package_name": "evil",
            "package_version": "1.0",
            "syscall_name": "tcp_connect",
            "dst_ip": "8.8.8.8",
            "dst_port": 53,
            "severity": "MEDIUM",
        }],
    }
    r = client.post("/v1/anonymize", json=payload)
    assert r.status_code == 200
    out = r.json()
    assert out["events"][0]["dst_ip"].startswith("PUBLIC_")
