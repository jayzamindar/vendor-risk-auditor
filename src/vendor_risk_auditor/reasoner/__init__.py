"""AI reasoning clients and prompt compilation."""

from vendor_risk_auditor.reasoner.client import GeminiReasonerClient
from vendor_risk_auditor.reasoner.openrouter import (
    OpenRouterFallbackClient,
    strip_think_and_fences,
)
from vendor_risk_auditor.reasoner.prompt_compiler import (
    compile_telemetry_prompt,
    redact_sensitive_secrets,
    sanitize_untrusted_text,
)

__all__ = [
    "GeminiReasonerClient",
    "OpenRouterFallbackClient",
    "compile_telemetry_prompt",
    "redact_sensitive_secrets",
    "sanitize_untrusted_text",
    "strip_think_and_fences",
]
