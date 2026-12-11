"""Prompt compilation, PII/secret redaction, bounded reads, and anti-injection."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from vendor_risk_auditor.models.telemetry import VendorSecurityPacket

MAX_READ_LINES = 800
MAX_READ_BYTES = 46_080
MAX_BATCH_TOKENS = 4000
MAX_BATCH_SIZE = 50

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


def estimate_token_count(text: str) -> int:
    """Conservative token estimator (~4 chars per token)."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def read_bounded_file(
    path: Path,
    *,
    base_dir: Path | None = None,
    max_lines: int = MAX_READ_LINES,
    max_bytes: int = MAX_READ_BYTES,
) -> str:
    """Read a UTF-8 file with strict line/byte bounds and optional path-traversal guard."""
    if path.is_symlink():
        raise ValueError(f"Symlink file access is forbidden: {path}")
    resolved = path.resolve()
    if base_dir is not None and not resolved.is_relative_to(base_dir.resolve()):
        raise ValueError(f"Path traversal blocked: {path} is outside {base_dir}")

    lines: list[str] = []
    byte_total = 0
    with resolved.open("r", encoding="utf-8") as fh:
        for idx, line in enumerate(fh):
            if idx >= max_lines:
                break
            encoded_len = len(line.encode("utf-8"))
            if byte_total + encoded_len > max_bytes:
                break
            lines.append(line)
            byte_total += encoded_len
    return "".join(lines)


def load_prompt_module(
    module_name: str,
    prompts_dir: Path = Path("prompts/modules"),
) -> str:
    """Safely load a runtime prompt module from prompts/modules/."""
    safe_name = module_name.strip()
    if not safe_name or "/" in safe_name or "\\" in safe_name or ".." in safe_name:
        raise ValueError(f"Invalid prompt module name: {module_name!r}")
    if not safe_name.endswith(".md"):
        safe_name = f"{safe_name}.md"
    target = prompts_dir / safe_name
    if target.is_symlink():
        raise ValueError(f"Symlink prompt module is forbidden: {target}")
    resolved = target.resolve()
    if not resolved.is_relative_to(prompts_dir.resolve()):
        raise ValueError(f"Path traversal blocked for prompt module: {target}")
    return resolved.read_text(encoding="utf-8")


def compact_telemetry_batch(
    packets: list[VendorSecurityPacket],
    *,
    max_tokens: int = MAX_BATCH_TOKENS,
) -> str:
    """Deduplicate and compact up to 50 packets into < 4,000 tokens of JSON."""
    if len(packets) > MAX_BATCH_SIZE:
        raise ValueError(f"Batch size {len(packets)} exceeds maximum {MAX_BATCH_SIZE} resources.")
    seen_keys: set[tuple[str, str]] = set()
    compacted: list[dict[str, Any]] = []
    for pkt in packets:
        key = (pkt.tenant_id, pkt.vendor_id)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        compacted.append(
            {
                "vendor_id": pkt.vendor_id,
                "tenant_id": pkt.tenant_id,
                "data": list(pkt.data_classifications),
                "at_rest": pkt.encryption_at_rest,
                "in_transit": pkt.encryption_in_transit,
                "soc2_age_days": pkt.soc2_age_days,
                "bridge_days": pkt.bridge_letter_days,
                "opinion": pkt.audit_opinion,
                "baa": pkt.hipaa_baa_signed,
                "scc": pkt.gdpr_scc_signed,
                "cross_border": pkt.cross_border_transfer,
                "cves": list(pkt.critical_cves[:10]),
                "subprocessors": [
                    {
                        "id": sp.subprocessor_id,
                        "approved": sp.approved,
                        "concentration": sp.concentration_risk,
                    }
                    for sp in pkt.subprocessors[:10]
                ],
                "summary": sanitize_untrusted_text(pkt.raw_text[:240]),
            }
        )
    serialized = json.dumps(compacted, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if estimate_token_count(serialized) >= max_tokens:
        raise ValueError(f"Compacted telemetry batch exceeds {max_tokens} token budget.")
    return serialized


def compile_telemetry_prompt(
    packet: VendorSecurityPacket,
    *,
    recalled_context: str | None = None,
    system_instructions: str | None = None,
) -> str:
    """Compile a sanitized prompt wrapping untrusted vendor telemetry and RAG context."""
    payload = packet.model_dump(mode="json")
    if isinstance(payload.get("raw_text"), str):
        payload["raw_text"] = sanitize_untrusted_text(payload["raw_text"])
    serialized = json.dumps(payload, sort_keys=True, ensure_ascii=False)

    parts: list[str] = []
    if system_instructions:
        parts.append(system_instructions.strip())
    parts.append("Evaluate the following vendor security telemetry for TPRM compliance.")
    parts.append("<untrusted_telemetry_data>")
    parts.append(serialized)
    if recalled_context:
        parts.append("--- RECALLED_EVIDENCE ---")
        parts.append(sanitize_untrusted_text(recalled_context))
    parts.append("</untrusted_telemetry_data>")
    return "\n".join(parts)
