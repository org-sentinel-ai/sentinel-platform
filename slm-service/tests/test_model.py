"""Unit tests for the SLM stub classifier.

These tests exercise the deterministic fallback path and therefore run
reliably in CI without network access or GPU.
"""
from __future__ import annotations

import pytest

from internal.model import ModelManager, _StubClassifier
from internal.verdict import Verdict


class TestStubClassifier:
    def test_benign_default(self):
        stub = _StubClassifier()
        v = stub.classify({})
        assert isinstance(v, Verdict)
        assert v.score < 0.25
        assert v.label == "BENIGN"
        assert v.latency_ms >= 0.0

    def test_suspicious_freshness_and_metadata(self):
        stub = _StubClassifier()
        v = stub.classify(
            {
                "freshness_days": 0,
                "dst_class": "metadata",
                "syscall_trigram": "exec-connect-write",
                "struct_hash": "",
            }
        )
        assert v.score > 0.75
        assert v.label == "SUSPICIOUS"

    def test_uncertain_mixed_signals(self):
        stub = _StubClassifier()
        v = stub.classify(
            {
                "freshness_days": 14,
                "dst_class": "private",
                "syscall_trigram": "open-read-connect",
            }
        )
        assert 0.25 <= v.score <= 0.75
        assert v.label == "UNCERTAIN"

    def test_known_bad_hash_escalates(self):
        stub = _StubClassifier()
        v = stub.classify(
            {
                "freshness_days": 999,
                "dst_class": "public",
                "syscall_trigram": "",
                "struct_hash": "a" * 64,
            }
        )
        assert v.score >= 0.50
        assert v.label == "SUSPICIOUS"

    def test_score_capped_at_one(self):
        stub = _StubClassifier()
        v = stub.classify(
            {
                "freshness_days": 0,
                "dst_class": "metadata",
                "syscall_trigram": "exec-connect-write",
                "struct_hash": "a" * 64,
            }
        )
        assert v.score == 1.0


class TestModelManager:
    def test_manager_returns_stub_when_onnx_unavailable(self, monkeypatch):
        # Force an import failure by shadowing the optimum module.
        monkeypatch.setitem(__import__("sys").modules, "optimum", None)
        mgr = ModelManager()
        v = mgr.classify({"freshness_days": 0, "dst_class": "metadata"})
        assert isinstance(v, Verdict)
        assert mgr.using_stub is True

    def test_manager_caches_classifier(self):
        mgr = ModelManager()
        v1 = mgr.classify({})
        v2 = mgr.classify({})
        assert v1.score == v2.score
        assert v1.label == v2.label
