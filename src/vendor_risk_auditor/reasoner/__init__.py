"""AI reasoning clients, prompt compilation, RAG, skills, and semantic cache."""

from vendor_risk_auditor.reasoner.client import GeminiReasonerClient
from vendor_risk_auditor.reasoner.openrouter import (
    OpenRouterFallbackClient,
    strip_think_and_fences,
)
from vendor_risk_auditor.reasoner.prompt_compiler import (
    compact_telemetry_batch,
    compile_telemetry_prompt,
    load_prompt_module,
    read_bounded_file,
    redact_sensitive_secrets,
    sanitize_untrusted_text,
)
from vendor_risk_auditor.reasoner.rag import (
    HybridRagRetriever,
    RetrievedChunk,
    sanitize_and_normalize_chunk,
    sanitize_fts5_query,
    verify_grounded_citations,
)
from vendor_risk_auditor.reasoner.resilience import (
    CircuitBreakerTrippedError,
    CostCircuitBreaker,
    RamWatchdogError,
    check_ram_watchdog,
    execute_with_backoff,
)
from vendor_risk_auditor.reasoner.schema import (
    ALLOWED_GEMINI_FIELDS,
    clean_gemini_schema,
)
from vendor_risk_auditor.reasoner.semantic_cache import (
    SemanticCacheStore,
    compute_policy_version_hash,
)
from vendor_risk_auditor.reasoner.skills import (
    LoadedSkill,
    SkillManifest,
    load_skill_manifest,
)

__all__ = [
    "ALLOWED_GEMINI_FIELDS",
    "CircuitBreakerTrippedError",
    "CostCircuitBreaker",
    "GeminiReasonerClient",
    "HybridRagRetriever",
    "LoadedSkill",
    "OpenRouterFallbackClient",
    "RamWatchdogError",
    "RetrievedChunk",
    "SemanticCacheStore",
    "SkillManifest",
    "check_ram_watchdog",
    "clean_gemini_schema",
    "compact_telemetry_batch",
    "compile_telemetry_prompt",
    "compute_policy_version_hash",
    "execute_with_backoff",
    "load_prompt_module",
    "load_skill_manifest",
    "read_bounded_file",
    "redact_sensitive_secrets",
    "sanitize_and_normalize_chunk",
    "sanitize_fts5_query",
    "sanitize_untrusted_text",
    "strip_think_and_fences",
    "verify_grounded_citations",
]
