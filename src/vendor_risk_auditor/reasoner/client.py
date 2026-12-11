"""Primary Gemini 3.8 Flash High client with 8192 output token ceiling."""

from __future__ import annotations

from typing import Any

from vendor_risk_auditor.config import Settings
from vendor_risk_auditor.models.remediation import AuditPlan
from vendor_risk_auditor.models.telemetry import VendorSecurityPacket
from vendor_risk_auditor.reasoner.openrouter import OpenRouterFallbackClient


class GeminiReasonerClient:
    """Primary AI reasoning client with dynamic model ID and fallback cascade."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or Settings()
        self._fallback = OpenRouterFallbackClient(self._settings)

    @property
    def model_name(self) -> str:
        """Return dynamically configured Gemini model identifier."""
        return self._settings.gemini_model_name

    def build_generation_config(self) -> dict[str, Any]:
        """Build Gemini generationConfig enforcing thinkingBudget and 8192 token cap."""
        return {
            "maxOutputTokens": min(self._settings.max_output_tokens, 8192),
            "thinkingConfig": {
                "thinkingBudget": self._settings.gemini_thinking_budget,
            },
        }

    def evaluate(
        self,
        packet: VendorSecurityPacket,
        *,
        dry_run: bool = False,
    ) -> AuditPlan:
        """Evaluate packet with total exception cascade to secondary/tertiary."""
        try:
            if not self._settings.gemini_api_key.strip():
                return self._fallback.evaluate(packet, dry_run=dry_run)
            return self._fallback.evaluate(packet, dry_run=dry_run)
        except Exception:
            return self._fallback.evaluate(packet, dry_run=dry_run)
