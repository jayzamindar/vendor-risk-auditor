"""Cross-session long-term memory store (MemoryService pattern, Task 6.5)."""

from __future__ import annotations

import asyncio
import re
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path

from filelock import FileLock
from pydantic import BaseModel, ConfigDict, Field

from vendor_risk_auditor.guardrails.quarantine import detect_prompt_injection
from vendor_risk_auditor.models.telemetry import normalize_nfkc, validate_safe_identifier
from vendor_risk_auditor.reasoner.prompt_compiler import (
    estimate_token_count,
    sanitize_untrusted_text,
)

_MEMORY_SCHEMA_VERSION = 1
_MS_PER_DAY = 86_400_000
_MAX_TOP_K = 5
_MAX_RECALL_TOKENS = 1500

_PII_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
)


def _redact_pii_and_injections(text: str) -> str:
    """Apply NFKC normalization, delimiter/secret sanitization, and PII redaction."""
    normalized = normalize_nfkc(text)
    cleaned = sanitize_untrusted_text(normalized)
    for pattern, replacement in _PII_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


class MemoryRecord(BaseModel):
    """Frozen tenant-scoped long-term memory entry."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    memory_id: str
    tenant_id: str
    entity_id: str
    category: str = Field(min_length=1, max_length=64)
    wrapped_content: str
    created_at_ms: int = Field(ge=0)
    expires_at_ms: int = Field(gt=0)


class MemoryService:
    """Tenant-partitioned SQLite WAL long-term memory store with TTL decay."""

    def __init__(
        self,
        db_path: Path = Path("data/vendor_memory.db"),
        *,
        filelock_timeout_sec: float = 10.0,
        ttl_days: int = 90,
    ) -> None:
        self._db_path = db_path
        self._lock_path = db_path.with_suffix(".db.lock")
        self._filelock_timeout_sec = filelock_timeout_sec
        self._ttl_days = max(1, ttl_days)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _write_lock(self) -> FileLock:
        return FileLock(str(self._lock_path), timeout=self._filelock_timeout_sec)

    def _init_schema(self) -> None:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._write_lock():
            conn = self._connect()
            try:
                version_row = conn.execute("PRAGMA user_version;").fetchone()
                current_version = int(version_row[0]) if version_row else 0
                if current_version < _MEMORY_SCHEMA_VERSION:
                    conn.execute("BEGIN IMMEDIATE;")
                    try:
                        conn.execute(
                            """
                            CREATE TABLE IF NOT EXISTS long_term_memories (
                                memory_id TEXT PRIMARY KEY,
                                tenant_id TEXT NOT NULL,
                                entity_id TEXT NOT NULL,
                                category TEXT NOT NULL,
                                content TEXT NOT NULL,
                                created_at_ms INTEGER NOT NULL,
                                expires_at_ms INTEGER NOT NULL
                            )
                            """
                        )
                        conn.execute(
                            """
                            CREATE INDEX IF NOT EXISTS idx_ltm_tenant_entity
                            ON long_term_memories(tenant_id, entity_id, expires_at_ms)
                            """
                        )
                        conn.execute(f"PRAGMA user_version = {_MEMORY_SCHEMA_VERSION};")
                        conn.execute("COMMIT;")
                    except Exception:
                        conn.execute("ROLLBACK;")
                        raise
            finally:
                conn.close()

    def store_memory(
        self,
        *,
        tenant_id: str,
        entity_id: str,
        category: str,
        content: str,
        now_ms: int | None = None,
        ttl_days: int | None = None,
    ) -> MemoryRecord:
        """Sanitize, NFKC-normalize, and persist a tenant-scoped long-term memory."""
        safe_tenant = validate_safe_identifier(tenant_id, "tenant_id")
        safe_entity = validate_safe_identifier(entity_id, "entity_id")
        safe_category = normalize_nfkc(category).strip() or "general"

        if detect_prompt_injection(content):
            raise ValueError("PROMPT_INJECTION_DETECTED: refused to persist tainted memory.")

        sanitized_content = _redact_pii_and_injections(content)
        effective_now = now_ms if now_ms is not None else int(datetime.now(UTC).timestamp() * 1000)
        effective_ttl_days = max(1, ttl_days if ttl_days is not None else self._ttl_days)
        expires_at_ms = effective_now + effective_ttl_days * _MS_PER_DAY
        memory_id = f"mem-{uuid.uuid4().hex[:16]}"

        with self._write_lock():
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    conn.execute(
                        """
                        INSERT INTO long_term_memories (
                            memory_id, tenant_id, entity_id, category,
                            content, created_at_ms, expires_at_ms
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            memory_id,
                            safe_tenant,
                            safe_entity,
                            safe_category,
                            sanitized_content,
                            effective_now,
                            expires_at_ms,
                        ),
                    )
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()

        return MemoryRecord(
            memory_id=memory_id,
            tenant_id=safe_tenant,
            entity_id=safe_entity,
            category=safe_category,
            wrapped_content=(
                f"<untrusted_telemetry_data>{sanitized_content}</untrusted_telemetry_data>"
            ),
            created_at_ms=effective_now,
            expires_at_ms=expires_at_ms,
        )

    async def astore_memory(
        self,
        *,
        tenant_id: str,
        entity_id: str,
        category: str,
        content: str,
        now_ms: int | None = None,
        ttl_days: int | None = None,
    ) -> MemoryRecord:
        """Async wrapper offloading FileLock SQLite write via asyncio.to_thread()."""
        return await asyncio.to_thread(
            self.store_memory,
            tenant_id=tenant_id,
            entity_id=entity_id,
            category=category,
            content=content,
            now_ms=now_ms,
            ttl_days=ttl_days,
        )

    def recall_memories(
        self,
        *,
        tenant_id: str,
        entity_id: str | None = None,
        top_k: int = 5,
        now_ms: int | None = None,
    ) -> list[MemoryRecord]:
        """Lock-free MVCC recall partitioned by tenant_id, top_k <= 5, < 1500 tokens."""
        safe_tenant = validate_safe_identifier(tenant_id, "tenant_id")
        bounded_k = max(1, min(top_k, _MAX_TOP_K))
        effective_now = now_ms if now_ms is not None else int(datetime.now(UTC).timestamp() * 1000)

        conn = self._connect()
        try:
            if entity_id is not None:
                safe_entity = validate_safe_identifier(entity_id, "entity_id")
                rows = conn.execute(
                    """
                    SELECT memory_id, tenant_id, entity_id, category,
                           content, created_at_ms, expires_at_ms
                    FROM long_term_memories
                    WHERE tenant_id = ? AND entity_id = ? AND expires_at_ms > ?
                    ORDER BY created_at_ms DESC
                    LIMIT ?
                    """,
                    (safe_tenant, safe_entity, effective_now, bounded_k),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT memory_id, tenant_id, entity_id, category,
                           content, created_at_ms, expires_at_ms
                    FROM long_term_memories
                    WHERE tenant_id = ? AND expires_at_ms > ?
                    ORDER BY created_at_ms DESC
                    LIMIT ?
                    """,
                    (safe_tenant, effective_now, bounded_k),
                ).fetchall()
        finally:
            conn.close()

        results: list[MemoryRecord] = []
        running_tokens = 0
        for row in rows:
            raw_content = str(row["content"])
            wrapped = f"<untrusted_telemetry_data>{raw_content}</untrusted_telemetry_data>"
            entry_tokens = estimate_token_count(wrapped)
            if running_tokens + entry_tokens >= _MAX_RECALL_TOKENS:
                break
            running_tokens += entry_tokens
            results.append(
                MemoryRecord(
                    memory_id=str(row["memory_id"]),
                    tenant_id=str(row["tenant_id"]),
                    entity_id=str(row["entity_id"]),
                    category=str(row["category"]),
                    wrapped_content=wrapped,
                    created_at_ms=int(row["created_at_ms"]),
                    expires_at_ms=int(row["expires_at_ms"]),
                )
            )
        return results

    def prune_expired(self, *, now_ms: int | None = None) -> int:
        """Delete expired long-term memories under FileLock."""
        effective_now = now_ms if now_ms is not None else int(datetime.now(UTC).timestamp() * 1000)
        with self._write_lock():
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    cur = conn.execute(
                        "DELETE FROM long_term_memories WHERE expires_at_ms <= ?",
                        (effective_now,),
                    )
                    conn.execute("COMMIT;")
                    return int(cur.rowcount)
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()
