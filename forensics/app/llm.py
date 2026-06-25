"""Claude integration with prompt caching, structured-output validation,
schema-failure retry, and a hard daily cost cap.

The system prompt + few-shot examples are marked
``cache_control={"type": "ephemeral"}`` so subsequent requests within
the 5-minute prompt-cache window pay only for the dynamic alert body.
"""
from __future__ import annotations

import json
import logging
import os
from typing import Any, Dict, Optional, Tuple

from pydantic import ValidationError

from .models import ForensicsResponse, GeminiVerification, PostMortem, SafePinPatch, SlackBlock, SlackCard
from .cost import CostTracker
from .audit import AuditLog

try:
    import google.generativeai as genai
except Exception:
    genai = None

log = logging.getLogger(__name__)

# Per PRD §4: Tier-2 uses Claude.  We target Sonnet 4.6 by default and
# fall back to a degraded template-only response when no API key is set
# or the spend cap is exhausted.
DEFAULT_MODEL = os.environ.get("FORENSICS_MODEL", "claude-sonnet-4-6")

# Conservative pre-call projection in USD.  The actual cost is computed
# from the response token counts after the call returns.
PROJECTED_COST_USD_PER_CALL = 0.15

# Sonnet 4.6 published pricing as of writing ($/M tokens).
INPUT_PRICE_USD_PER_M = 3.0
OUTPUT_PRICE_USD_PER_M = 15.0
CACHE_WRITE_PRICE_USD_PER_M = 3.75
CACHE_READ_PRICE_USD_PER_M = 0.30


SYSTEM_PROMPT = """\
You are Sentinel's Tier-2 forensic analyst.

You will be given an *anonymised* alert envelope describing a suspected
supply-chain incident: a runtime behaviour observed inside a customer
service that does not match the historical capability fingerprint of the
package it came from.

You must return STRICT JSON (no commentary, no Markdown wrapper)
matching this schema exactly:

{
  "post_mortem_md": "string -- Markdown blameless post-mortem",
  "safe_pin_patch": {
    "ecosystem": "pypi|npm",
    "offending_package": "string",
    "offending_version": "string",
    "safe_version": "string",
    "rationale": "string"
  },
  "slack_card": {
    "text": "string -- fallback plain text",
    "severity": "CRITICAL|HIGH|MEDIUM|LOW|INFO",
    "blocks": [
      {"type": "section", "text": {"type": "mrkdwn", "text": "string"}}
    ]
  }
}

Hard rules:
- NEVER include the real customer IP, package, or pod name; the envelope
  is already scrubbed and identifiers like ``pkg_<hex>`` or ``IMDS`` are
  the canonical references.
- The post-mortem is blameless and structured: Summary, Timeline, Impact,
  Root Cause, Remediation.
- The safe_pin_patch must propose the closest plausibly-safe version
  (typically the immediately prior minor release).
- The slack_card must contain a severity emoji block and a "View alert"
  action button block.
"""

FEW_SHOT_USER = """\
Anonymised alert envelope:

{
  "alert_id": "alrt-demo",
  "severity": "CRITICAL",
  "summary": "Outbound connection to IMDS from a process owned by pkg_abc",
  "blast_radius": "1 pod in svc-ddd",
  "events": [
    {
      "service_name": "svc-ddd",
      "package_name": "pypi:pkg_abc",
      "package_version": "1.2.3",
      "syscall_name": "tcp_connect",
      "dst_ip": "IMDS",
      "dst_port": 80,
      "severity": "CRITICAL"
    }
  ]
}
"""

FEW_SHOT_ASSISTANT = json.dumps({
    "post_mortem_md": (
        "# Post-mortem: alrt-demo\n\n"
        "## Summary\nPackage pypi:pkg_abc@1.2.3 issued a TCP connect to the "
        "instance metadata service (IMDS) — a capability not observed in "
        "any prior version of this package.\n\n"
        "## Timeline\n- T+0s: tcp_connect to IMDS on :80\n\n"
        "## Impact\nOne pod in svc-ddd; egress was attempted to the IMDS.\n\n"
        "## Root cause\nCapability drift: pkg_abc@1.2.3 added previously-"
        "absent network egress.\n\n"
        "## Remediation\nRoll back to the immediately-prior minor release "
        "and Safe-Pin via the bot."
    ),
    "safe_pin_patch": {
        "ecosystem": "pypi",
        "offending_package": "pkg_abc",
        "offending_version": "1.2.3",
        "safe_version": "1.1.0",
        "rationale": "Last release without NETWORK_EGRESS capability.",
    },
    "slack_card": {
        "text": "Sentinel CRITICAL: pkg_abc@1.2.3 reached IMDS",
        "severity": "CRITICAL",
        "blocks": [
            {"type": "section", "text": {"type": "mrkdwn", "text": "*Sentinel Alert* :rotating_light:"}},
            {"type": "section", "text": {"type": "mrkdwn", "text": "Package `pkg_abc@1.2.3` connected to IMDS."}},
        ],
    },
})

# Anthropic tool-use definition.  Passing a tool with a JSON Schema
# input_schema forces the model to emit structured data via a tool_use
# content block instead of hand-rolling JSON in plain text.  This is
# critical for small local models (8B etc.) that reliably produce
# schema-valid output through tool-use but frequently omit fields or
# malform JSON when asked to generate JSON text.
FORENSICS_TOOLS = [
    {
        "name": "emit_forensics",
        "description": "Emit the structured forensics analysis result",
        "input_schema": ForensicsResponse.model_json_schema(),
    },
]


class GeminiClient:
    """Optional Gemini Pro cross-check for CRITICAL incidents."""

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or os.environ.get("GEMINI_API_KEY")
        self._model = None
        if not self.api_key:
            log.info("GEMINI_API_KEY not set; Gemini cross-check disabled")
            return
        if genai is None:
            log.warning("google-generativeai not installed; Gemini unavailable")
            return
        try:
            genai.configure(api_key=self.api_key)
            self._model = genai.GenerativeModel("gemini-1.5-pro")
        except Exception as e:
            log.warning("Gemini init failed: %s", e)

    @property
    def enabled(self) -> bool:
        return self._model is not None

    def verify(self, post_mortem: PostMortem, envelope: Dict[str, Any]) -> GeminiVerification:
        if self._model is None:
            return GeminiVerification(
                agrees_with_root_cause=False,
                agrees_with_severity=False,
                additional_observations="Gemini cross-check disabled",
                severity="UNKNOWN",
            )
        prompt = self._build_prompt(post_mortem, envelope)
        try:
            resp = self._model.generate_content(prompt)
            text = resp.text
        except Exception as e:
            log.error("Gemini call failed: %s", e)
            return GeminiVerification(
                agrees_with_root_cause=False,
                agrees_with_severity=False,
                additional_observations=f"Gemini error: {e}",
                severity="UNKNOWN",
            )
        return self._parse_verification(text)

    @staticmethod
    def _build_prompt(post_mortem: PostMortem, envelope: Dict[str, Any]) -> str:
        return (
            "You are a forensic verification assistant.\n"
            "Review the following anonymised alert envelope and post-mortem analysis.\n"
            "Answer three questions:\n"
            "1. Do you agree with the root cause?\n"
            "2. Do you agree with the severity?\n"
            "3. Any additional observations?\n\n"
            "Return STRICT JSON with keys: agrees_with_root_cause (bool), "
            "agrees_with_severity (bool), additional_observations (string), severity (string).\n\n"
            f"Alert envelope:\n{json.dumps(envelope, indent=2)}\n\n"
            f"Post-mortem:\n"
            f"Executive summary: {post_mortem.executive_summary}\n"
            f"Root cause: {post_mortem.root_cause}\n"
            f"Remediation: {post_mortem.remediation}\n"
        )

    @staticmethod
    def _parse_verification(text: str) -> GeminiVerification:
        cleaned = text.strip()
        if cleaned.startswith("```"):
            cleaned = cleaned.split("\n", 1)[1] if "\n" in cleaned else cleaned
            cleaned = cleaned.rsplit("```", 1)[0]
        try:
            data = json.loads(cleaned)
            return GeminiVerification.model_validate(data)
        except Exception as e:
            log.warning("Gemini verification parse failed: %s", e)
            return GeminiVerification(
                agrees_with_root_cause=False,
                agrees_with_severity=False,
                additional_observations=f"Parse error: {e}",
                severity="UNKNOWN",
            )


class ForensicsLLM:
    """High-level driver for Claude calls with caching, retry, and cost cap."""

    def __init__(
        self,
        *,
        model: str = DEFAULT_MODEL,
        api_key: Optional[str] = None,
        cost: Optional[CostTracker] = None,
        audit: Optional[AuditLog] = None,
    ):
        self.model = model
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY")
        self.base_url = os.environ.get("ANTHROPIC_BASE_URL") or None
        self.cost = cost or CostTracker()
        self.audit = audit or AuditLog()
        self._gemini = GeminiClient()
        self._client = None
        # Activate when a real key is set OR a base_url override is configured
        # (LM Studio / Ollama / vLLM expose an Anthropic-compatible endpoint
        # but ignore the key — we pass a dummy so the SDK is happy).
        if self.api_key or self.base_url:
            try:
                import anthropic  # noqa: WPS433
                self._client = anthropic.Anthropic(
                    api_key=self.api_key or "lm-studio",
                    base_url=self.base_url,
                )
                if self.base_url:
                    log.info(
                        "forensics LLM pointed at %s (model=%s) — spend cap disabled",
                        self.base_url, self.model,
                    )
            except Exception as e:
                log.warning("anthropic SDK init failed; falling back to template: %s", e)

    # ------------------------------------------------------------------
    def cross_check_claude_result(self, claude_post_mortem: PostMortem, envelope: Dict[str, Any]) -> GeminiVerification:
        """Run Gemini verification against a Claude-produced post-mortem."""
        if not self._gemini.enabled:
            return GeminiVerification(
                agrees_with_root_cause=False,
                agrees_with_severity=False,
                additional_observations="Gemini cross-check disabled",
                severity="UNKNOWN",
            )
        return self._gemini.verify(claude_post_mortem, envelope)

    # ------------------------------------------------------------------
    def analyse(self, *, tenant_id: str, anonymised_envelope: Dict[str, Any]) -> ForensicsResponse:
        """Return a ForensicsResponse for the given anonymised envelope.

        If the LLM is unavailable (no API key, spend cap, repeated
        schema failure) we return a deterministic template response so
        the rest of the pipeline (safe-pin bot, Slack card) keeps
        functioning.
        """
        if self._client is None:
            log.info("no Anthropic client configured; returning template response")
            return self._template_response(anonymised_envelope)

        # Spend cap only applies to real Anthropic API calls; LM Studio /
        # other local endpoints are free, so we skip the check when a
        # base_url override is configured.
        if not self.base_url and self.cost.would_exceed(tenant_id, PROJECTED_COST_USD_PER_CALL):
            log.warning("daily spend cap hit for tenant=%s; returning template", tenant_id)
            return self._template_response(anonymised_envelope)

        prompt_user = "Anonymised alert envelope:\n\n" + json.dumps(anonymised_envelope, indent=2)

        last_error: Optional[str] = None
        for attempt in range(3):  # original + 2 corrective retries
            messages = [
                {"role": "user", "content": FEW_SHOT_USER},
                {"role": "assistant", "content": FEW_SHOT_ASSISTANT},
                {"role": "user", "content": prompt_user if attempt == 0
                 else f"{prompt_user}\n\nYour previous response failed schema validation: {last_error}\nReturn STRICT JSON only."},
            ]
            try:
                resp_text, cost_usd = self._call_claude(messages)
            except Exception as e:
                log.error("Claude call failed: %s", e)
                return self._template_response(anonymised_envelope)

            # Local backends are free; don't pollute the cost ledger.
            if self.base_url:
                cost_usd = 0.0
            self.cost.record(tenant_id, cost_usd)
            self.audit.record_call(
                tenant_id=tenant_id,
                request=messages,
                response=resp_text if isinstance(resp_text, str) else json.dumps(resp_text, default=str),
                cost_usd=cost_usd,
            )

            try:
                if isinstance(resp_text, dict):
                    parsed = ForensicsResponse.model_validate(resp_text)
                else:
                    parsed = self._parse_and_validate(resp_text)
                sev = (parsed.slack_card.severity or "").upper()
                if sev == "CRITICAL" and self._gemini.enabled:
                    pm = PostMortem(
                        executive_summary=parsed.post_mortem_md,
                        timeline=[],
                        root_cause="See post_mortem_md",
                        remediation="See post_mortem_md",
                    )
                    parsed.cross_check = self.cross_check_claude_result(pm, anonymised_envelope)
                return parsed
            except ValidationError as ve:
                last_error = str(ve)
                log.warning("schema validation failed on attempt %d: %s", attempt + 1, ve)
                continue
            except json.JSONDecodeError as je:
                last_error = f"json decode: {je}"
                log.warning("json decode failed on attempt %d: %s", attempt + 1, je)
                continue

        # All attempts failed; degrade gracefully.
        log.error("LLM never returned valid schema; returning template")
        return self._template_response(anonymised_envelope)

    # ------------------------------------------------------------------
    def _call_claude(self, messages) -> Tuple[Any, float]:
        """Invoke Claude with tool-use + prompt caching + few-shot.

        Tool-use forces structured output regardless of model quality.
        Returns (structured dict from the tool_use block, cost) on
        success, or (raw text string, cost) if the backend ignored
        the tool_choice directive (fallback path).
        """
        resp = self._client.messages.create(
            model=self.model,
            max_tokens=2048,
            system=[
                {
                    "type": "text",
                    "text": SYSTEM_PROMPT,
                    "cache_control": {"type": "ephemeral"},
                }
            ],
            messages=messages,
            tools=FORENSICS_TOOLS,
            tool_choice={"type": "tool", "name": "emit_forensics"},
        )
        cost_usd = self._estimate_cost(resp)

        # Preferred path: model called the emit_forensics tool.
        for block in resp.content:
            if getattr(block, "type", "") == "tool_use" and getattr(block, "name", "") == "emit_forensics":
                return block.input, cost_usd

        # Fallback: backends that ignore tool_choice return text blocks.
        text_parts = []
        for block in resp.content:
            if getattr(block, "type", "") == "text":
                text_parts.append(block.text)
        return "".join(text_parts).strip(), cost_usd

    @staticmethod
    def _estimate_cost(resp) -> float:
        u = getattr(resp, "usage", None)
        if u is None:
            return PROJECTED_COST_USD_PER_CALL
        input_tokens = getattr(u, "input_tokens", 0) or 0
        output_tokens = getattr(u, "output_tokens", 0) or 0
        cache_write = getattr(u, "cache_creation_input_tokens", 0) or 0
        cache_read = getattr(u, "cache_read_input_tokens", 0) or 0
        usd = (
            input_tokens * INPUT_PRICE_USD_PER_M / 1_000_000
            + output_tokens * OUTPUT_PRICE_USD_PER_M / 1_000_000
            + cache_write * CACHE_WRITE_PRICE_USD_PER_M / 1_000_000
            + cache_read * CACHE_READ_PRICE_USD_PER_M / 1_000_000
        )
        return round(usd, 6)

    # ------------------------------------------------------------------
    def _parse_and_validate(self, text: str) -> ForensicsResponse:
        """Strip optional ```json fences, parse JSON, and validate."""
        cleaned = text.strip()
        if cleaned.startswith("```"):
            # Drop the first line (``` or ```json) and the trailing fence.
            cleaned = cleaned.split("\n", 1)[1] if "\n" in cleaned else cleaned
            cleaned = cleaned.rsplit("```", 1)[0]
        payload = json.loads(cleaned)
        return ForensicsResponse.model_validate(payload)

    # ------------------------------------------------------------------
    @staticmethod
    def _template_response(envelope: Dict[str, Any]) -> ForensicsResponse:
        events = envelope.get("events") or [{}]
        first = events[0] if events else {}
        pkg = first.get("package_name", "unknown")
        ver = first.get("package_version", "unknown")
        sev = (envelope.get("severity") or first.get("severity") or "MEDIUM").upper()
        dst = first.get("dst_ip", "unknown")
        alert_id = envelope.get("alert_id", "unknown")
        ecosystem = "pypi" if pkg.startswith("pypi") else "npm"

        post_mortem_md = (
            f"# Post-mortem: {alert_id}\n\n"
            f"## Summary\nPackage `{pkg}@{ver}` performed an unexpected syscall "
            f"(`{first.get('syscall_name', 'n/a')}`) to `{dst}`.\n\n"
            "## Timeline\n- See alert events.\n\n"
            "## Root cause\nLikely capability drift; pending Tier-2 analysis.\n\n"
            "## Remediation\nReplace with the previous minor release via Safe-Pin Bot."
        )
        return ForensicsResponse(
            post_mortem_md=post_mortem_md,
            safe_pin_patch=SafePinPatch(
                ecosystem=ecosystem,
                offending_package=str(pkg).split(":")[-1],
                offending_version=str(ver),
                safe_version="UNKNOWN",
                rationale="Template response; live Tier-2 unavailable.",
            ),
            slack_card=SlackCard(
                text=f"Sentinel {sev} alert {alert_id}",
                severity=sev,
                blocks=[
                    SlackBlock(type="section", text={"type": "mrkdwn", "text": f"*Sentinel {sev} Alert*"}),
                    SlackBlock(type="section", text={"type": "mrkdwn", "text": f"Package `{pkg}@{ver}` -> `{dst}`"}),
                ],
            ),
        )
