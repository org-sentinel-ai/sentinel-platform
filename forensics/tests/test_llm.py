"""Unit tests for the LLM driver.

We mock the Anthropic client so the tests never make a network call.
"""
import json
import os
import tempfile

import pytest

os.environ.setdefault("ANONYMIZER_HMAC_KEY", "unittest-key")

from app.audit import AuditLog
from app.cost import CostTracker
from app.llm import ForensicsLLM


# ---------------------------------------------------------------------------
# Helpers: lightweight stand-ins for the Anthropic SDK objects.
# ---------------------------------------------------------------------------


class _Block:
    def __init__(self, text):
        self.type = "text"
        self.text = text


class _Usage:
    def __init__(self, *, in_tok=100, out_tok=200, cache_write=0, cache_read=0):
        self.input_tokens = in_tok
        self.output_tokens = out_tok
        self.cache_creation_input_tokens = cache_write
        self.cache_read_input_tokens = cache_read


class _Response:
    def __init__(self, text, **usage):
        self.content = [_Block(text)]
        self.usage = _Usage(**usage)


class _StubClient:
    def __init__(self, *texts):
        self._texts = list(texts)
        self.calls = 0

        class _Messages:
            outer = self

            def create(self_inner, **kwargs):
                self_inner.outer.calls += 1
                if not self_inner.outer._texts:
                    raise RuntimeError("no scripted response")
                return _Response(self_inner.outer._texts.pop(0))

        self.messages = _Messages()


VALID_PAYLOAD = json.dumps({
    "post_mortem_md": "# title\n\ndetails",
    "safe_pin_patch": {
        "ecosystem": "pypi",
        "offending_package": "evil",
        "offending_version": "1.0.0",
        "safe_version": "0.9.0",
        "rationale": "previous release lacked NETWORK_EGRESS",
    },
    "slack_card": {
        "text": "Sentinel alert",
        "severity": "CRITICAL",
        "blocks": [
            {"type": "section", "text": {"type": "mrkdwn", "text": "*sev*"}}
        ],
    },
})


@pytest.fixture()
def tmp_paths(tmp_path, monkeypatch):
    monkeypatch.setenv("AUDIT_DIR", str(tmp_path / "audit"))
    monkeypatch.setenv("COST_DB_PATH", str(tmp_path / "cost.sqlite"))
    monkeypatch.delenv("MINIO_ENDPOINT", raising=False)
    yield tmp_path


def _llm_with_stub(stub):
    llm = ForensicsLLM(model="test-model", api_key="not-used", cost=CostTracker(), audit=AuditLog())
    llm._client = stub
    return llm


def test_happy_path_returns_validated_response(tmp_paths):
    stub = _StubClient(VALID_PAYLOAD)
    llm = _llm_with_stub(stub)
    out = llm.analyse(tenant_id="t1", anonymised_envelope={"alert_id": "a", "events": []})
    assert out.safe_pin_patch.safe_version == "0.9.0"
    assert stub.calls == 1


def test_bad_json_triggers_corrective_retry(tmp_paths):
    stub = _StubClient("not-json", VALID_PAYLOAD)
    llm = _llm_with_stub(stub)
    out = llm.analyse(tenant_id="t2", anonymised_envelope={"alert_id": "a", "events": []})
    assert out.safe_pin_patch.offending_package == "evil"
    assert stub.calls == 2


def test_schema_failure_triggers_corrective_retry(tmp_paths):
    # First payload is JSON but missing a required field.
    bad = json.dumps({"post_mortem_md": "x", "safe_pin_patch": {"ecosystem": "pypi"}})
    stub = _StubClient(bad, VALID_PAYLOAD)
    llm = _llm_with_stub(stub)
    out = llm.analyse(tenant_id="t3", anonymised_envelope={"alert_id": "a", "events": []})
    assert out.slack_card.severity == "CRITICAL"
    assert stub.calls == 2


def test_three_failures_returns_template(tmp_paths):
    stub = _StubClient("nope", "still-nope", "{}")
    llm = _llm_with_stub(stub)
    out = llm.analyse(tenant_id="t4", anonymised_envelope={
        "alert_id": "demo",
        "severity": "HIGH",
        "events": [{
            "service_name": "svc", "package_name": "pypi:pkg_x", "package_version": "1",
            "syscall_name": "tcp_connect", "dst_ip": "IMDS", "dst_port": 80, "severity": "HIGH",
        }],
    })
    # Template fallback should still produce a valid response.
    assert "UNKNOWN" in out.safe_pin_patch.safe_version
    assert stub.calls == 3


def test_cost_cap_short_circuits(tmp_paths, monkeypatch):
    monkeypatch.setenv("MAX_SPEND_USD_PER_DAY", "0.001")
    cost = CostTracker(db_path=str(tmp_paths / "spend.sqlite"), daily_cap_usd=0.001)
    cost.record("t5", 0.005)
    stub = _StubClient(VALID_PAYLOAD)
    llm = ForensicsLLM(model="test-model", api_key="not-used", cost=cost, audit=AuditLog())
    llm._client = stub
    out = llm.analyse(tenant_id="t5", anonymised_envelope={"alert_id": "a", "events": []})
    # No Claude call should have been made.
    assert stub.calls == 0
    # Template fallback path.
    assert out.slack_card.severity in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}


def test_cost_estimate_includes_cache_tokens(tmp_paths):
    llm = ForensicsLLM(model="test-model", api_key="not-used")
    resp = _Response(VALID_PAYLOAD, in_tok=1000, out_tok=500, cache_write=500, cache_read=2000)
    usd = llm._estimate_cost(resp)
    assert usd > 0
    # Should be cheaper than a no-cache equivalent of 3500 input tokens at full price.
    no_cache = 3500 * 3.0 / 1_000_000 + 500 * 15.0 / 1_000_000
    assert usd < no_cache
