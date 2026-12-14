"""Centralized configuration for Vendor Risk Auditor."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_PLACEHOLDER_PREFIXES = (
    "replace-with-",
    "changeme",
    "default",
    "insecure",
    "local-demo-",
    "placeholder",
)


def _is_placeholder_or_empty(value: str) -> bool:
    normalized = value.strip().lower()
    if not normalized:
        return True
    return any(normalized.startswith(prefix) for prefix in _PLACEHOLDER_PREFIXES)


def validate_secret_entropy(name: str, value: str, *, min_length: int = 32) -> None:
    """Validate secret non-placeholder, minimum length, and character diversity."""
    if _is_placeholder_or_empty(value):
        raise RuntimeError(
            f"Fail-closed preflight error: {name} must be configured and non-placeholder."
        )
    stripped = value.strip()
    if len(stripped) < min_length or len(set(stripped)) < 10:
        raise RuntimeError(
            f"Fail-closed preflight error: {name} must be at least {min_length} characters "
            "with >= 10 unique characters."
        )


class Settings(BaseSettings):
    """Application settings loaded from environment variables and `.env`."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        frozen=True,
    )

    # Primary & Fallback AI Reasoning Engines
    gemini_api_key: str = ""
    gemini_model_name: str = "gemini-3.8-flash-high"
    gemini_thinking_budget: int = Field(default=2048, ge=0, le=32768)
    max_output_tokens: int = Field(default=8192, ge=1, le=8192)
    openrouter_api_key: str = ""

    # Cost, Token & Payload Circuit Breakers
    max_payload_size_bytes: int = Field(default=10_485_760, ge=1024, le=10_485_760)
    max_jsonrpc_batch_size: int = Field(default=10, ge=1, le=100)
    max_session_token_budget: int = Field(default=500_000, ge=1000)
    daily_api_cost_limit_usd: float = Field(default=10.00, gt=0.0)

    # Transport Auth, Cryptographic Signing & Webhooks
    mcp_api_key: str = ""
    plan_signing_secret: str = ""
    plan_signing_secret_previous: str = ""
    plan_signing_rotation_max_age_hours: int = Field(default=24, ge=1)
    plan_signing_rotation_started_at: str = ""
    allow_shared_mcp_key_fallback: bool = False
    vendor_risk_auditor_webhook_secret: str = ""

    # Runtime & API Gateway
    environment: Literal["development", "staging", "production"] = "development"
    require_auth: bool = True
    port: int = Field(default=8080, ge=1, le=65535)
    sse_drain_timeout_sec: float = Field(default=15.0, ge=1.0, le=25.0)

    # Persistence, Concurrency & Audit Ledger
    db_path: Path = Path("data/vendor_ledger.db")
    audit_log_dir: Path = Path("audit_logs")
    catalog_path: Path = Path("config/tprm_catalog.json")
    filelock_timeout_sec: float = Field(default=10.0, gt=0.0)
    decision_ledger_retention_days: int = Field(default=2555, ge=1)
    audit_log_max_file_mb: int = Field(default=50, ge=1)
    audit_log_max_retention_days: int = Field(default=30, ge=1)
    audit_log_max_size_mb: int = Field(default=500, ge=1)
    wal_checkpoint_max_mb: int = Field(default=50, ge=1)
    long_term_memory_ttl_days: int = Field(default=90, ge=1)

    # Tenant-Partitioned Semantic Cache
    semantic_cache_ttl_sec: int = Field(default=3600, ge=1)
    semantic_cache_similarity_threshold: float = Field(default=0.96, ge=0.0, le=1.0)
    semantic_cache_max_entries: int = Field(default=1000, ge=1)
    semantic_cache_global_max_entries: int = Field(default=5000, ge=1)

    # Isolated pypdf Child-Process Worker (ADV-006)
    pdf_worker_max_memory_mb: int = Field(default=512, ge=64)
    pdf_max_concurrent_workers: int = Field(default=2, ge=1)
    pdf_parse_timeout_sec: int = Field(default=30, ge=1)
    pdf_max_pages: int = Field(default=500, ge=1)
    pdf_max_extracted_chars: int = Field(default=2_000_000, ge=1)

    @model_validator(mode="after")
    def _enforce_production_fail_closed(self) -> Settings:
        if self.environment == "production":
            if not self.require_auth:
                raise RuntimeError(
                    "Fail-closed startup error: REQUIRE_AUTH must be true in production."
                )
            if _is_placeholder_or_empty(self.mcp_api_key):
                raise RuntimeError(
                    "Fail-closed startup error: MCP_API_KEY must be configured in production."
                )
            if _is_placeholder_or_empty(self.plan_signing_secret):
                raise RuntimeError(
                    "Fail-closed startup error: PLAN_SIGNING_SECRET must be configured "
                    "in production."
                )
            if _is_placeholder_or_empty(self.vendor_risk_auditor_webhook_secret):
                raise RuntimeError(
                    "Fail-closed startup error: VENDOR_RISK_AUDITOR_WEBHOOK_SECRET must be "
                    "configured in production."
                )
        if (
            self.plan_signing_secret_previous
            and self.plan_signing_secret
            and self.plan_signing_secret_previous == self.plan_signing_secret
        ):
            raise RuntimeError(
                "Fail-closed startup error: PLAN_SIGNING_SECRET_PREVIOUS must differ "
                "from PLAN_SIGNING_SECRET."
            )
        return self


Config = Settings


def get_settings() -> Settings:
    """Return a newly loaded Settings instance."""
    return Settings()
