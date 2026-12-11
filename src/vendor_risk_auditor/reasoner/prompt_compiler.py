"""Prompt compilation, PII/secret redaction, and anti-injection sanitization."""

from __future__ import annotations

import json
import re

from vendor_risk_auditor.models.telemetry import VendorSecurityPacket

_DELIMITER_SANITIZE_RE = re.compile(
    r"<\s*/?\s*(?:untrusted_telemetry_data|system|instructions)\s*>",
    re.IGNORECASE,
)

_SECRET_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(apiKey=)[^&\s\"']+", re.IGNORECASE), r"\1***"),
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]+", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), "[REDACTED_GEMINI_KEY]"),
    (re.compile(r"\bsk-[A-Za-z0-9]{16,}\b"), "[REDACTED_API_KEY]"),
)


def redact_sensitive_secrets(text: str) -> str:
    """Redact common API keys and bearer tokens from text."""
    redacted = text
    for pattern, replacement in _SECRET_REDACTION_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def sanitize_untrusted_text(text: str) -> str:
    """Strip injection delimiters and redact secrets from untrusted telemetry."""
    cleaned = _DELIMITER_SANITIZE_RE.sub("[FILTERED_TAG]", text)
    return redact_sensitive_secrets(cleaned)


def compile_telemetry_prompt(packet: VendorSecurityPacket) -> str:
    """Compile a sanitized prompt wrapping untrusted vendor telemetry."""
    payload = packet.model_dump(mode="json")
    if isinstance(payload.get("raw_text"), str):
        payload["raw_text"] = sanitize_untrusted_text(payload["raw_text"])
    serialized = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    return (
        "Evaluate the following vendor security telemetry for TPRM compliance.\n"
        "<untrusted_telemetry_data>\n"
        f"{serialized}\n"
        "</untrusted_telemetry_data>"
    )
