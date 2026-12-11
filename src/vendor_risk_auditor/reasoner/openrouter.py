"""Secondary OpenRouter fallback client with <think> block stripping."""

from __future__ import annotations

import json
import logging
import re
import time
from collections.abc import Callable
from typing import Any

import httpx

from vendor_risk_auditor.config import Settings
from vendor_risk_auditor.guardrails.quarantine import GuardrailEngine
from vendor_risk_auditor.heuristics.engine import HeuristicEngine
from vendor_risk_auditor.models.remediation import AuditPlan, RemediationAction
from vendor_risk_auditor.models.telemetry import VendorSecurityPacket
from vendor_risk_auditor.reasoner.prompt_compiler import compile_telemetry_prompt
from vendor_risk_auditor.reasoner.resilience import (
    CircuitBreakerTrippedError,
    CostCircuitBreaker,
    check_ram_watchdog,
    execute_with_backoff,
)

logger = logging.getLogger(__name__)

DEFAULT_OPENROUTER_MODEL = "qwen/qwen-2.5-coder-32b-instruct"
OPENROUTER_API_URL = "https://openrouter.ai/api/v1/chat/completions"

_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.IGNORECASE | re.DOTALL)
_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE | re.MULTILINE)


def strip_think_and_fences(raw_text: str) -> str:
    """Remove <think>...</think> reasoning blocks and markdown code fences."""
    without_think = _THINK_BLOCK_RE.sub("", raw_text)
    return _CODE_FENCE_RE.sub("", without_think).strip()


class OpenRouterFallbackClient:
    """Secondary fallback client cascading cleanly to Tertiary heuristics."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        http_client: httpx.Client | None = None,
        circuit_breaker: CostCircuitBreaker | None = None,
        memory_probe_mb: Callable[[], float] | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        model_name: str = DEFAULT_OPENROUTER_MODEL,
    ) -> None:
        self._settings = settings or Settings()
        self._http_client = http_client
        self._circuit_breaker = circuit_breaker or CostCircuitBreaker(
            max_session_tokens=self._settings.max_session_token_budget,
            daily_cost_limit_usd=self._settings.daily_api_cost_limit_usd,
        )
        self._memory_probe_mb = memory_probe_mb
        self._sleep_fn = sleep_fn
        self._model_name = model_name
        self._guardrails = GuardrailEngine(
            signing_secret=self._settings.plan_signing_secret,
        )
        self._heuristics = HeuristicEngine(
            signing_secret=self._settings.plan_signing_secret,
        )
        self.last_cascade_reason: str | None = None

    def _call_openrouter_api(self, prompt: str) -> dict[str, Any]:
        """Execute OpenRouter chat completions request with backoff and jitter."""
        headers = {
            "Authorization": f"Bearer {self._settings.openrouter_api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": self._model_name,
            "max_tokens": min(self._settings.max_output_tokens, 8192),
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are a TPRM security auditor. Return only valid JSON matching "
                        "RemediationAction."
                    ),
                },
                {"role": "user", "content": prompt},
            ],
        }

        def _do_post() -> dict[str, Any]:
            if self._http_client is not None:
                resp = self._http_client.post(
                    OPENROUTER_API_URL,
                    headers=headers,
                    json=payload,
                    timeout=30.0,
                )
            else:
                with httpx.Client(timeout=30.0) as client:
                    resp = client.post(OPENROUTER_API_URL, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
            if not isinstance(data, dict):
                raise ValueError("OpenRouter response JSON must be an object.")
            return data

        return execute_with_backoff(_do_post, sleep_fn=self._sleep_fn)

    def evaluate(
        self,
        packet: VendorSecurityPacket,
        *,
        dry_run: bool = False,
    ) -> AuditPlan:
        """Evaluate packet via secondary path or cascade to tertiary heuristics."""
        self.last_cascade_reason = None
        if not self._settings.openrouter_api_key.strip():
            self.last_cascade_reason = "OPENROUTER_API_KEY_MISSING"
            return self._heuristics.evaluate(packet, dry_run=dry_run)

        try:
            self._circuit_breaker.check_or_raise()
            check_ram_watchdog(memory_probe_mb=self._memory_probe_mb)
            prompt = compile_telemetry_prompt(packet)
            response_data = self._call_openrouter_api(prompt)

            usage = response_data.get("usage", {})
            if isinstance(usage, dict):
                prompt_tokens = int(usage.get("prompt_tokens", 0) or 0)
                completion_tokens = int(usage.get("completion_tokens", 0) or 0)
                est_cost = (prompt_tokens + completion_tokens) * 0.000001
                self._circuit_breaker.record_usage(
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                    cost_usd=est_cost,
                )

            choices = response_data.get("choices")
            if not isinstance(choices, list) or not choices:
                raise ValueError("OpenRouter response missing choices.")
            message = choices[0].get("message", {})
            raw_content = message.get("content") if isinstance(message, dict) else None
            if not isinstance(raw_content, str) or not raw_content.strip():
                raise ValueError("OpenRouter response returned empty content.")

            cleaned_json = strip_think_and_fences(raw_content)
            parsed = json.loads(cleaned_json)
            action = RemediationAction.model_validate(parsed)
            safe_action, safe_risk, safe_mitigations = self._heuristics.apply_safety_floors(
                packet,
                proposed_action=action.action_type,
                proposed_risk_score=action.risk_score,
                proposed_mitigations=action.mitigations,
            )
            return self._guardrails.build_validated_plan(
                vendor_id=packet.vendor_id,
                tenant_id=packet.tenant_id,
                requester_id=packet.requester_id,
                action_type=safe_action,
                risk_score=safe_risk,
                rationale=action.rationale,
                mitigations=safe_mitigations,
                citations=action.citations or packet.citations,
                raw_text=packet.raw_text,
                engine_source="secondary",
                dry_run=dry_run,
            )
        except CircuitBreakerTrippedError as exc:
            self.last_cascade_reason = f"CIRCUIT_BREAKER:{exc}"
            logger.warning("Secondary circuit breaker tripped: %s", exc)
            return self._heuristics.evaluate(packet, dry_run=dry_run)
        except Exception as exc:
            self.last_cascade_reason = f"{type(exc).__name__}:{exc}"
            logger.warning(
                "Secondary OpenRouter cascade to Tertiary heuristics: %s",
                self.last_cascade_reason,
            )
            return self._heuristics.evaluate(packet, dry_run=dry_run)
