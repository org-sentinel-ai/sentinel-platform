"""SLM model manager.

On startup we attempt to download and load a small pre-quantised ONNX model
from the HuggingFace Hub.  If the network is unreachable, the runtime is
missing, or the model ID is invalid we transparently fall back to a
deterministic rule-based stub classifier that works entirely offline.
"""
from __future__ import annotations

import logging
import os
import time
from typing import Optional, Union

from .verdict import Verdict

logger = logging.getLogger(__name__)

# Known bad structural hashes — populated from a threat-intel feed in
# production.  Here we keep a tiny static set so the stub is deterministic.
_KNOWN_BAD_HASHES: set[str] = {
    "a" * 64,
    "b" * 64,
}

# Default model — DistilBERT SST-2 ONNX (~66 MB).  It is *not* security-
# trained; it exists only to exercise the inference plumbing.  The stub
# classifier is the reliable production fallback.
_HF_MODEL_ID = os.getenv("SLM_MODEL_ID", "distilbert-base-uncased-finetuned-sst-2-english")


class _StubClassifier:
    """Deterministic, explainable, offline classifier.

    Heuristics mirror the signals a real distilled security SLM would
    learn: package freshness, destination reputation, syscall patterns,
    and structural hash reputation.
    """

    def classify(self, features: dict) -> Verdict:
        t0 = time.perf_counter()
        score = 0.0

        # 1. Freshness — younger packages are riskier.
        freshness = features.get("freshness_days", 999)
        if freshness < 1:
            score += 0.45
        elif freshness < 7:
            score += 0.25
        elif freshness < 30:
            score += 0.10

        # 2. Destination class — metadata / IMDS is high-value target.
        dst_class = features.get("dst_class", "unknown")
        if dst_class in ("metadata", "imds", "169.254.169.254"):
            score += 0.30
        elif dst_class in ("private", "internal", "loopback"):
            score += 0.16

        # 3. Syscall trigram — connect paired with exec/write/send is suspicious.
        trigram = features.get("syscall_trigram", "")
        if "connect" in trigram:
            if any(bad in trigram for bad in ("exec", "spawn", "write", "send")):
                score += 0.25

        # 4. Structural hash — exact match against known-bad list.
        struct_hash = features.get("struct_hash", "")
        if struct_hash in _KNOWN_BAD_HASHES:
            score += 0.50

        score = round(min(1.0, score), 4)

        if score >= 0.50:
            label = "SUSPICIOUS"
        elif score < 0.25:
            label = "BENIGN"
        else:
            label = "UNCERTAIN"

        latency_ms = round((time.perf_counter() - t0) * 1000, 3)
        return Verdict(score=score, label=label, latency_ms=latency_ms)


class _OpenAICompatClassifier:
    """LM Studio / Ollama / vLLM classifier via the OpenAI-compatible
    chat-completions endpoint. Used when ``SLM_BACKEND=openai_compat``.
    """

    def __init__(self, base_url: str, model: str, api_key: str = "lm-studio") -> None:
        import httpx
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self._client = httpx.Client(timeout=10.0)
        logger.info(
            "Tier-1 SLM using openai_compat backend %s (model=%s)",
            self.base_url, self.model,
        )

    def classify(self, features: dict) -> Verdict:
        import json
        t0 = time.perf_counter()
        prompt = (
            "You are Sentinel's Tier-1 supply-chain runtime advisory classifier.\n"
            "Score how likely the runtime features below describe a malicious\n"
            "supply-chain event in a Kubernetes workload. Higher = more malicious.\n\n"
            "Feature semantics:\n"
            "- freshness_days: days since the package version was first observed.\n"
            "  0 = brand-new (high risk), 365+ = mature (lower risk).\n"
            "- dst_class: destination network class. `metadata` / `imds` /\n"
            "  `169.254.169.254` is the AWS IMDS — high risk if hit from a\n"
            "  workload that has no business calling it.\n"
            "- syscall_trigram: ordered syscalls. Combinations like\n"
            "  open-connect-write, fork-execve-connect, mmap-mprotect-connect\n"
            "  are classic exfiltration / reverse-shell shapes.\n"
            "- struct_hash: structural AST hash of the package shipped bytes.\n"
            "  A match against known-bad is high signal; unfamiliar is neutral.\n\n"
            f"freshness_days: {features.get('freshness_days', 0)}\n"
            f"dst_class: {features.get('dst_class', 'unknown')}\n"
            f"syscall_trigram: {features.get('syscall_trigram', '')}\n"
            f"struct_hash: {features.get('struct_hash', '')}\n\n"
            "Return JSON only: {\"score\": <number 0..1>, \"reason\": \"<short clause>\"}."
        )
        score: float = 0.0
        try:
            resp = self._client.post(
                f"{self.base_url}/chat/completions",
                headers={"Authorization": f"Bearer {self.api_key}"},
                json={
                    "model": self.model,
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.1,
                    "max_tokens": 200,
                    # LM Studio / vLLM grammar-enforced JSON via the OpenAI
                    # response_format API. Forces well-formed output even on
                    # small models (Phi-3.5-mini etc.).
                    "response_format": {
                        "type": "json_schema",
                        "json_schema": {
                            "name": "verdict",
                            "strict": True,
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "score": {"type": "number", "minimum": 0, "maximum": 1},
                                    "reason": {"type": "string"},
                                },
                                "required": ["score", "reason"],
                                "additionalProperties": False,
                            },
                        },
                    },
                },
            )
            resp.raise_for_status()
            text = resp.json()["choices"][0]["message"]["content"].strip()
            if text.startswith("```"):
                text = text.split("\n", 1)[1] if "\n" in text else text
                text = text.rsplit("```", 1)[0]
            parsed = json.loads(text)
            score = max(0.0, min(1.0, float(parsed.get("score", 0.0))))
        except Exception as exc:
            logger.warning("openai_compat classify failed: %s — returning BENIGN", exc)

        if score >= 0.50:
            label = "SUSPICIOUS"
        elif score < 0.25:
            label = "BENIGN"
        else:
            label = "UNCERTAIN"
        latency_ms = round((time.perf_counter() - t0) * 1000, 3)
        return Verdict(score=score, label=label, latency_ms=latency_ms)


class _OnnxClassifier:
    """ONNX Runtime classifier loaded via optimum."""

    def __init__(self, model_id: str) -> None:
        # Lazy imports so that missing torch / transformers / optimum
        # throws *inside* this constructor and is caught by ModelManager.
        from optimum.onnxruntime import ORTModelForSequenceClassification
        from transformers import AutoTokenizer
        import torch  # noqa: F401 — ensures runtime is present

        self.tokenizer = AutoTokenizer.from_pretrained(model_id)
        self.model = ORTModelForSequenceClassification.from_pretrained(model_id)
        logger.info("loaded ONNX model %s", model_id)

    def classify(self, features: dict) -> Verdict:
        import torch

        t0 = time.perf_counter()

        prompt = (
            f"freshness_days={features.get('freshness_days', 0)} "
            f"struct_hash={features.get('struct_hash', '')} "
            f"dst_class={features.get('dst_class', 'unknown')} "
            f"syscall_trigram={features.get('syscall_trigram', '')}"
        )

        inputs = self.tokenizer(prompt, return_tensors="pt", truncation=True, max_length=128)
        with torch.no_grad():
            outputs = self.model(**inputs)

        logits = outputs.logits[0]
        probs = torch.softmax(logits, dim=0)
        # Map index 1 (POSITIVE / higher logit) to suspicious.
        score = float(probs[1])
        label = "SUSPICIOUS" if score > 0.5 else "BENIGN"

        latency_ms = round((time.perf_counter() - t0) * 1000, 3)
        return Verdict(score=score, label=label, latency_ms=latency_ms)


class ModelManager:
    """Singleton-ish model manager with transparent fallback."""

    def __init__(self) -> None:
        self._classifier: Optional[Union[_OnnxClassifier, _StubClassifier, _OpenAICompatClassifier]] = None
        self._load_error: Optional[Exception] = None

    def _load(self) -> Union[_OnnxClassifier, _StubClassifier, _OpenAICompatClassifier]:
        if self._classifier is not None:
            return self._classifier

        backend = os.getenv("SLM_BACKEND", "auto").lower()

        if backend == "openai_compat":
            base = os.getenv("SLM_OPENAI_BASE_URL", "http://localhost:1234/v1")
            model = os.getenv("SLM_OPENAI_MODEL", "phi-3.5-mini-instruct")
            # docker-compose passes empty string when the env var is unset
            # (via ${VAR:-}); `getenv` only honours the default for *missing*
            # keys, not empty values. Fall back explicitly.
            api_key = os.getenv("SLM_OPENAI_API_KEY") or "lm-studio"
            try:
                self._classifier = _OpenAICompatClassifier(base, model, api_key)
                return self._classifier
            except Exception as exc:
                self._load_error = exc
                logger.warning(
                    "openai_compat backend init failed (%s); falling back to stub",
                    exc,
                )
                self._classifier = _StubClassifier()
                return self._classifier

        if backend == "stub":
            self._classifier = _StubClassifier()
            logger.info("Tier-1 SLM using deterministic stub classifier (SLM_BACKEND=stub)")
            return self._classifier

        # backend == "auto" or "onnx" — existing behaviour.
        try:
            classifier = _OnnxClassifier(_HF_MODEL_ID)
            self._classifier = classifier
            logger.info("using ONNX classifier for model %s", _HF_MODEL_ID)
            return classifier
        except Exception as exc:
            self._load_error = exc
            logger.warning(
                "ONNX model load failed (%s); falling back to deterministic stub classifier",
                exc,
            )
            self._classifier = _StubClassifier()
            return self._classifier

    def classify(self, features: dict) -> Verdict:
        return self._load().classify(features)

    @property
    def using_stub(self) -> bool:
        """Exposed for healthz / metrics."""
        self._load()
        return isinstance(self._classifier, _StubClassifier)
