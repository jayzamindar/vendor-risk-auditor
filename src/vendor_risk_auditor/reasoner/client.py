"""Primary Gemini 3.8 Flash High client with 8192 output token ceiling."""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable
from typing import Any

import httpx

from vendor_risk_auditor.config import Settings
from vendor_risk_auditor.guardrails.quarantine import GuardrailEngine
from vendor_risk_auditor.heuristics.engine import HeuristicEngine
from vendor_risk_auditor.models.remediation import AuditPlan, RemediationAction
from vendor_risk_auditor.models.telemetry import VendorSecurityPacket
from vendor_risk_auditor.reasoner.openrouter import OpenRouterFallbackClient
from vendor_risk_auditor.reasoner.prompt_compiler import compile_telemetry_prompt
from vendor_risk_auditor.reasoner.resilience import (
    CircuitBreakerTrippedError,
    CostCircuitBreaker,
    check_ram_watchdog,
    execute_with_backoff,
)
from vendor_risk_auditor.reasoner.schema import (
    clean_gemini_schema,
    verify_gemini_schema_preflight,
)

logger = logging.getLogger(__name__)

GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"


class GeminiReasonerClient:
    """Primary AI reasoning client with dynamic model ID and fallback cascade."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        http_client: httpx.Client | None = None,
        circuit_breaker: CostCircuitBreaker | None = None,
        memory_probe_mb: Callable[[], float] | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self._settings = settings or Settings()
        self._http_client = http_client
        self._circuit_breaker = circuit_breaker or CostCircuitBreaker(
            max_session_tokens=self._settings.max_session_token_budget,
            daily_cost_limit_usd=self._settings.daily_api_cost_limit_usd,
        )
        self._memory_probe_mb = memory_probe_mb
        self._sleep_fn = sleep_fn
        self._guardrails = GuardrailEngine(
            signing_secret=self._settings.plan_signing_secret,
        )
        self._heuristics = HeuristicEngine(
            signing_secret=self._settings.plan_signing_secret,
        )
        self._fallback = OpenRouterFallbackClient(
            self._settings,
            http_client=http_client,
            circuit_breaker=self._circuit_breaker,
            memory_probe_mb=memory_probe_mb,
            sleep_fn=sleep_fn,
        )
        self.last_cascade_reason: str | None = None
        self.cascade_count: int = 0

    @property
    def model_name(self) -> str:
        """Return dynamically configured Gemini model identifier."""
        return self._settings.gemini_model_name

    @property
    def circuit_breaker(self) -> CostCircuitBreaker:
        """Return active token and cost circuit breaker."""
        return self._circuit_breaker

    def build_generation_config(
        self,
        response_schema: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Build Gemini generationConfig enforcing thinkingBudget, 8192 cap, and schema."""
        raw_schema = (
            response_schema
            if response_schema is not None
            else RemediationAction.model_json_schema()
        )
        return {
            "maxOutputTokens": min(self._settings.max_output_tokens, 8192),
            "thinkingConfig": {
                "thinkingBudget": self._settings.gemini_thinking_budget,
            },
            "responseMimeType": "application/json",
            "responseSchema": clean_gemini_schema(raw_schema),
        }

    def preflight_response_schema(
        self,
        response_schema: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Validate responseSchema locally and against live/mocked Gemini endpoint."""
        raw_schema = (
            response_schema
            if response_schema is not None
            else RemediationAction.model_json_schema()
        )
        return verify_gemini_schema_preflight(
            raw_schema,
            api_key=self._settings.gemini_api_key,
            model_name=self.model_name,
            http_client=self._http_client,
        )

    def _call_gemini_api(self, prompt: str) -> dict[str, Any]:
        """Invoke Gemini generateContent endpoint with exponential backoff & jitter."""
        url = f"{GEMINI_API_BASE}/{self.model_name}:generateContent"
        headers = {
            "x-goog-api-key": self._settings.gemini_api_key,
            "Content-Type": "application/json",
        }
        body = {
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            "generationConfig": self.build_generation_config(),
        }

        def _do_post() -> dict[str, Any]:
            if self._http_client is not None:
                resp = self._http_client.post(url, headers=headers, json=body, timeout=30.0)
            else:
                with httpx.Client(timeout=30.0) as client:
                    resp = client.post(url, headers=headers, json=body)
            resp.raise_for_status()
            data = resp.json()
            if not isinstance(data, dict):
                raise ValueError("Gemini response JSON must be an object.")
            return data

        return execute_with_backoff(_do_post, sleep_fn=self._sleep_fn)

    def _cascade_secondary(
        self,
        packet: VendorSecurityPacket,
        reason: str,
        *,
        dry_run: bool,
    ) -> AuditPlan:
        self.last_cascade_reason = reason
        self.cascade_count += 1
        logger.warning("Primary Gemini cascading to Secondary: %s", reason)
        return self._fallback.evaluate(packet, dry_run=dry_run)

    def evaluate(
        self,
        packet: VendorSecurityPacket,
        *,
        dry_run: bool = False,
        recalled_context: str | None = None,
    ) -> AuditPlan:
        """Evaluate packet with total exception cascade to secondary/tertiary."""
        self.last_cascade_reason = None

        try:
            self._circuit_breaker.check_or_raise()
        except CircuitBreakerTrippedError as exc:
            # Circuit breaker breach halts ALL frontier LLM calls -> direct to Tertiary
            self.last_cascade_reason = f"CIRCUIT_BREAKER:{exc}"
            self.cascade_count += 1
            logger.warning("Circuit breaker tripped; routing directly to Tertiary: %s", exc)
            return self._heuristics.evaluate(packet, dry_run=dry_run)

        if not self._settings.gemini_api_key.strip():
            return self._cascade_secondary(
                packet,
                "GEMINI_API_KEY_MISSING",
                dry_run=dry_run,
            )

        try:
            check_ram_watchdog(memory_probe_mb=self._memory_probe_mb)
            prompt = compile_telemetry_prompt(packet, recalled_context=recalled_context)
            response_data = self._call_gemini_api(prompt)

            usage_meta = response_data.get("usageMetadata", {})
            if isinstance(usage_meta, dict):
                prompt_tokens = int(usage_meta.get("promptTokenCount", 0) or 0)
                candidates_tokens = int(usage_meta.get("candidatesTokenCount", 0) or 0)
                # Conservative planning cost estimate for circuit breaker accounting
                est_cost = (prompt_tokens * 0.00000015) + (candidates_tokens * 0.00000060)
                self._circuit_breaker.record_usage(
                    prompt_tokens=prompt_tokens,
                    completion_tokens=candidates_tokens,
                    cost_usd=est_cost,
                )

            candidates = response_data.get("candidates")
            if not isinstance(candidates, list) or not candidates:
                raise ValueError("Gemini response missing candidates.")
            content = candidates[0].get("content", {})
            parts = content.get("parts") if isinstance(content, dict) else None
            if not isinstance(parts, list) or not parts:
                raise ValueError("Gemini response missing content parts.")
            raw_text = parts[0].get("text") if isinstance(parts[0], dict) else None
            if not isinstance(raw_text, str) or not raw_text.strip():
                raise ValueError("Gemini response returned empty text.")

            parsed = json.loads(raw_text)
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
                engine_source="primary",
                dry_run=dry_run,
            )
        except CircuitBreakerTrippedError as exc:
            self.last_cascade_reason = f"CIRCUIT_BREAKER:{exc}"
            self.cascade_count += 1
            return self._heuristics.evaluate(packet, dry_run=dry_run)
        except Exception as exc:
            return self._cascade_secondary(
                packet,
                f"{type(exc).__name__}:{exc}",
                dry_run=dry_run,
            )
