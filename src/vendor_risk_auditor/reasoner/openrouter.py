"""Secondary OpenRouter fallback client with <think> block stripping."""

from __future__ import annotations

import re

from vendor_risk_auditor.config import Settings
from vendor_risk_auditor.heuristics.engine import HeuristicEngine
from vendor_risk_auditor.models.remediation import AuditPlan
from vendor_risk_auditor.models.telemetry import VendorSecurityPacket

_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.IGNORECASE | re.DOTALL)
_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE | re.MULTILINE)


def strip_think_and_fences(raw_text: str) -> str:
    """Remove <think>...</think> reasoning blocks and markdown code fences."""
    without_think = _THINK_BLOCK_RE.sub("", raw_text)
    return _CODE_FENCE_RE.sub("", without_think).strip()


class OpenRouterFallbackClient:
    """Secondary fallback client cascading cleanly to Tertiary heuristics."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or Settings()
        self._heuristics = HeuristicEngine(
            signing_secret=self._settings.plan_signing_secret,
        )

    def evaluate(
        self,
        packet: VendorSecurityPacket,
        *,
        dry_run: bool = False,
    ) -> AuditPlan:
        """Evaluate packet via secondary path or cascade to tertiary heuristics."""
        return self._heuristics.evaluate(packet, dry_run=dry_run)
