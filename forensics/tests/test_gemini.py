"""Unit tests for the optional Gemini cross-check path.

We mock the Gemini client so no network call is made.
"""
import os
import json
import pytest

os.environ.setdefault("ANONYMIZER_HMAC_KEY", "unittest-key")

from app.llm import ForensicsLLM, GeminiClient
from app.models import PostMortem, GeminiVerification
from app.cost import CostTracker
from app.audit import AuditLog


class _FakeGeminiModel:
    def generate_content(self, prompt):
        class Resp:
            text = json.dumps({
                "agrees_with_root_cause": True,
                "agrees_with_severity": True,
                "additional_observations": "Consistent with alert data",
                "severity": "CRITICAL",
            })
        return Resp()


@pytest.fixture()
def tmp_paths(tmp_path, monkeypatch):
    monkeypatch.setenv("AUDIT_DIR", str(tmp_path / "audit"))
    monkeypatch.setenv("COST_DB_PATH", str(tmp_path / "cost.sqlite"))
    monkeypatch.delenv("MINIO_ENDPOINT", raising=False)
    yield tmp_path


def test_gemini_disabled_when_no_key(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    client = GeminiClient()
    assert client.enabled is False
    pm = PostMortem(executive_summary="test", timeline=[], root_cause="root", remediation="fix")
    result = client.verify(pm, {"alert_id": "a"})
    assert result.agrees_with_root_cause is False
    assert "disabled" in result.additional_observations.lower()


def test_gemini_verification_parses_response(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key")
    client = GeminiClient()
    client._model = _FakeGeminiModel()
    assert client.enabled is True
    pm = PostMortem(executive_summary="test", timeline=[], root_cause="root", remediation="fix")
    result = client.verify(pm, {"alert_id": "a", "severity": "CRITICAL"})
    assert result.agrees_with_root_cause is True
    assert result.agrees_with_severity is True
    assert result.additional_observations == "Consistent with alert data"
    assert result.severity == "CRITICAL"


def test_cross_check_skipped_for_medium_severity(tmp_paths, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key")
    llm = ForensicsLLM(model="test-model", api_key="not-used", cost=CostTracker(), audit=AuditLog())

    class _Block:
        def __init__(self, text):
            self.type = "text"
            self.text = text

    class _Resp:
        def __init__(self, text):
            self.content = [_Block(text)]
            self.usage = None

    class _Msgs:
        def create(self, **kwargs):
            return _Resp(json.dumps({
                "post_mortem_md": "md",
                "safe_pin_patch": {
                    "ecosystem": "pypi",
                    "offending_package": "pkg",
                    "offending_version": "1.0",
                    "safe_version": "0.9",
                    "rationale": "r",
                },
                "slack_card": {
                    "text": "t",
                    "severity": "MEDIUM",
                    "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": "x"}}],
                },
            }))

    class _Cl:
        messages = _Msgs()

    llm._client = _Cl()
    llm._gemini._model = _FakeGeminiModel()
    out = llm.analyse(tenant_id="t", anonymised_envelope={"alert_id": "a", "severity": "MEDIUM", "events": []})
    assert out.cross_check is None


def test_cross_check_attached_for_critical(tmp_paths, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key")
    llm = ForensicsLLM(model="test-model", api_key="not-used", cost=CostTracker(), audit=AuditLog())

    class _Block:
        def __init__(self, text):
            self.type = "text"
            self.text = text

    class _Resp:
        def __init__(self, text):
            self.content = [_Block(text)]
            self.usage = None

    class _Msgs:
        def create(self, **kwargs):
            return _Resp(json.dumps({
                "post_mortem_md": "md",
                "safe_pin_patch": {
                    "ecosystem": "pypi",
                    "offending_package": "pkg",
                    "offending_version": "1.0",
                    "safe_version": "0.9",
                    "rationale": "r",
                },
                "slack_card": {
                    "text": "t",
                    "severity": "CRITICAL",
                    "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": "x"}}],
                },
            }))

    class _Cl:
        messages = _Msgs()

    llm._client = _Cl()
    llm._gemini._model = _FakeGeminiModel()
    out = llm.analyse(tenant_id="t", anonymised_envelope={"alert_id": "a", "severity": "CRITICAL", "events": []})
    assert out.cross_check is not None
    assert out.cross_check.agrees_with_root_cause is True
    assert out.cross_check.severity == "CRITICAL"


def test_cross_check_method_directly():
    llm = ForensicsLLM(model="test-model", api_key="not-used", cost=CostTracker(), audit=AuditLog())
    pm = PostMortem(executive_summary="exec", timeline=[], root_cause="root", remediation="rem")
    result = llm.cross_check_claude_result(pm, {"alert_id": "x"})
    assert result.agrees_with_root_cause is False
    assert "disabled" in result.additional_observations.lower()
