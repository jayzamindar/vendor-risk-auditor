"""Tenant-scoped SQLite WAL semantic cache with GuardrailEngine re-sealing."""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import time
import uuid
from collections.abc import Sequence
from pathlib import Path

import numpy as np
from filelock import FileLock

from vendor_risk_auditor.config import Settings
from vendor_risk_auditor.guardrails.quarantine import GuardrailEngine
from vendor_risk_auditor.models.remediation import AuditPlan, RiskScore
from vendor_risk_auditor.models.telemetry import (
    VALID_ACTION_TYPES,
    VendorSecurityPacket,
    normalize_nfkc,
    validate_safe_identifier,
)
from vendor_risk_auditor.reasoner.prompt_compiler import sanitize_untrusted_text

_CACHE_SCHEMA_VERSION = 1


def compute_policy_version_hash(
    catalog_path: Path,
    prompt_hash: str = "v1",
) -> str:
    """Compute SHA-256 policy hash over ActionType allowlist, prompt hash, and catalog."""
    catalog_digest = "MISSING_CATALOG"
    if catalog_path.is_file():
        catalog_digest = hashlib.sha256(catalog_path.read_bytes()).hexdigest()
    payload = json.dumps(
        {
            "action_types": list(VALID_ACTION_TYPES),
            "catalog_sha256": catalog_digest,
            "prompt_hash": prompt_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _safe_cosine_similarity(vec_a: Sequence[float], vec_b: Sequence[float]) -> float | None:
    """Compute cosine similarity rejecting NaN/Inf, dimension mismatch, and zero-norm."""
    if not vec_a or len(vec_a) != len(vec_b):
        return None
    if not (all(math.isfinite(x) for x in vec_a) and all(math.isfinite(x) for x in vec_b)):
        return None
    arr_a = np.asarray(vec_a, dtype=np.float64)
    arr_b = np.asarray(vec_b, dtype=np.float64)
    norm_a = float(np.linalg.norm(arr_a))
    norm_b = float(np.linalg.norm(arr_b))
    if norm_a <= 1e-12 or norm_b <= 1e-12:
        return None
    return float(np.dot(arr_a, arr_b) / (norm_a * norm_b))


class SemanticCacheStore:
    """SQLite WAL semantic cache partitioned by (tenant_id, embedding_model_id, policy_hash)."""

    def __init__(
        self,
        db_path: Path = Path("data/semantic_cache.db"),
        settings: Settings | None = None,
    ) -> None:
        self._settings = settings or Settings()
        self._db_path = db_path
        self._lock_path = db_path.with_suffix(".db.lock")
        self._guardrails = GuardrailEngine(
            signing_secret=self._settings.plan_signing_secret,
        )
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _write_lock(self) -> FileLock:
        return FileLock(str(self._lock_path), timeout=self._settings.filelock_timeout_sec)

    def _init_schema(self) -> None:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._write_lock():
            conn = self._connect()
            try:
                version_row = conn.execute("PRAGMA user_version;").fetchone()
                current_version = int(version_row[0]) if version_row else 0
                if current_version < _CACHE_SCHEMA_VERSION:
                    conn.execute("BEGIN IMMEDIATE;")
                    try:
                        conn.execute(
                            """
                            CREATE TABLE IF NOT EXISTS semantic_cache (
                                cache_id TEXT PRIMARY KEY,
                                tenant_id TEXT NOT NULL,
                                embedding_model_id TEXT NOT NULL,
                                policy_version_hash TEXT NOT NULL,
                                prompt_sha256 TEXT NOT NULL,
                                sanitized_prompt TEXT NOT NULL,
                                embedding_json TEXT NOT NULL,
                                action_type TEXT NOT NULL,
                                risk_score INTEGER NOT NULL,
                                rationale TEXT NOT NULL,
                                mitigations_json TEXT NOT NULL,
                                created_at_ms INTEGER NOT NULL,
                                last_accessed_ms INTEGER NOT NULL,
                                expires_at_ms INTEGER NOT NULL
                            )
                            """
                        )
                        conn.execute(
                            """
                            CREATE INDEX IF NOT EXISTS idx_semantic_cache_partition
                            ON semantic_cache(
                                tenant_id, embedding_model_id, policy_version_hash, expires_at_ms
                            )
                            """
                        )
                        conn.execute(f"PRAGMA user_version = {_CACHE_SCHEMA_VERSION};")
                        conn.execute("COMMIT;")
                    except Exception:
                        conn.execute("ROLLBACK;")
                        raise
            finally:
                conn.close()

    def _evict_expired_and_lru(
        self,
        conn: sqlite3.Connection,
        *,
        tenant_id: str,
        now_ms: int,
    ) -> None:
        """Prune expired rows, enforce per-tenant cap (1000), and global cap (5000)."""
        conn.execute("DELETE FROM semantic_cache WHERE expires_at_ms <= ?", (now_ms,))

        tenant_cap = self._settings.semantic_cache_max_entries
        tenant_count_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM semantic_cache WHERE tenant_id = ?",
            (tenant_id,),
        ).fetchone()
        tenant_count = int(tenant_count_row["cnt"]) if tenant_count_row else 0
        if tenant_count > tenant_cap:
            excess = tenant_count - tenant_cap
            conn.execute(
                """
                DELETE FROM semantic_cache
                WHERE cache_id IN (
                    SELECT cache_id FROM semantic_cache
                    WHERE tenant_id = ?
                    ORDER BY last_accessed_ms ASC
                    LIMIT ?
                )
                """,
                (tenant_id, excess),
            )

        global_cap = self._settings.semantic_cache_global_max_entries
        global_count_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM semantic_cache",
        ).fetchone()
        global_count = int(global_count_row["cnt"]) if global_count_row else 0
        if global_count > global_cap:
            excess = global_count - global_cap
            conn.execute(
                """
                DELETE FROM semantic_cache
                WHERE cache_id IN (
                    SELECT cache_id FROM semantic_cache
                    ORDER BY last_accessed_ms ASC
                    LIMIT ?
                )
                """,
                (excess,),
            )

    def put(
        self,
        *,
        tenant_id: str,
        embedding_model_id: str,
        policy_version_hash: str,
        prompt_text: str,
        embedding: Sequence[float],
        plan: AuditPlan,
        now_ms: int | None = None,
    ) -> str | None:
        """Store a sanitized cache entry; refuse caching Risk >= 3 or invalid vectors."""
        if plan.risk_score >= 3 or plan.quarantined:
            return None
        if not embedding or not all(math.isfinite(x) for x in embedding):
            return None
        norm = float(np.linalg.norm(np.asarray(embedding, dtype=np.float64)))
        if norm <= 1e-12:
            return None

        safe_tenant = validate_safe_identifier(tenant_id, "tenant_id")
        sanitized_prompt = sanitize_untrusted_text(normalize_nfkc(prompt_text))
        prompt_sha256 = hashlib.sha256(sanitized_prompt.encode("utf-8")).hexdigest()
        ts_ms = now_ms if now_ms is not None else int(time.time() * 1000)
        expires_at_ms = ts_ms + (self._settings.semantic_cache_ttl_sec * 1000)
        cache_id = f"sc-{uuid.uuid4().hex}"

        with self._write_lock():
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    conn.execute(
                        """
                        INSERT INTO semantic_cache (
                            cache_id, tenant_id, embedding_model_id, policy_version_hash,
                            prompt_sha256, sanitized_prompt, embedding_json, action_type,
                            risk_score, rationale, mitigations_json, created_at_ms,
                            last_accessed_ms, expires_at_ms
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            cache_id,
                            safe_tenant,
                            embedding_model_id,
                            policy_version_hash,
                            prompt_sha256,
                            sanitized_prompt,
                            json.dumps([float(x) for x in embedding]),
                            plan.action_type,
                            int(plan.risk_score),
                            sanitize_untrusted_text(plan.rationale),
                            json.dumps(list(plan.mitigations)),
                            ts_ms,
                            ts_ms,
                            expires_at_ms,
                        ),
                    )
                    self._evict_expired_and_lru(conn, tenant_id=safe_tenant, now_ms=ts_ms)
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()
        return cache_id

    def lookup(
        self,
        *,
        packet: VendorSecurityPacket,
        embedding_model_id: str,
        policy_version_hash: str,
        prompt_text: str,
        query_embedding: Sequence[float],
        prescreen_risk_score: int | None = None,
        now_ms: int | None = None,
        dry_run: bool = False,
    ) -> AuditPlan | None:
        """Query tenant-partitioned semantic cache and re-seal hits via GuardrailEngine."""
        if prescreen_risk_score is not None and prescreen_risk_score >= 3:
            return None

        safe_tenant = validate_safe_identifier(packet.tenant_id, "tenant_id")
        sanitized_prompt = sanitize_untrusted_text(normalize_nfkc(prompt_text))
        prompt_sha256 = hashlib.sha256(sanitized_prompt.encode("utf-8")).hexdigest()
        ts_ms = now_ms if now_ms is not None else int(time.time() * 1000)
        threshold = self._settings.semantic_cache_similarity_threshold

        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT cache_id, prompt_sha256, embedding_json, action_type,
                       risk_score, rationale, mitigations_json
                FROM semantic_cache
                WHERE tenant_id = ?
                  AND embedding_model_id = ?
                  AND policy_version_hash = ?
                  AND expires_at_ms > ?
                """,
                (safe_tenant, embedding_model_id, policy_version_hash, ts_ms),
            ).fetchall()
        finally:
            conn.close()

        best_row: sqlite3.Row | None = None
        best_sim = -1.0
        for row in rows:
            if int(row["risk_score"]) >= 3:
                continue
            if str(row["prompt_sha256"]) == prompt_sha256:
                best_row = row
                best_sim = 1.0
                break
            emb = json.loads(str(row["embedding_json"]))
            sim = _safe_cosine_similarity(query_embedding, emb)
            if sim is not None and sim >= threshold and sim > best_sim:
                best_sim = sim
                best_row = row

        if best_row is None:
            return None

        with self._write_lock():
            wconn = self._connect()
            try:
                wconn.execute("BEGIN IMMEDIATE;")
                wconn.execute(
                    "UPDATE semantic_cache SET last_accessed_ms = ? WHERE cache_id = ?",
                    (ts_ms, str(best_row["cache_id"])),
                )
                wconn.execute("COMMIT;")
            finally:
                wconn.close()

        raw_mitigations = json.loads(str(best_row["mitigations_json"]))
        mitigations = tuple(str(m) for m in raw_mitigations)
        risk_val = int(best_row["risk_score"])
        risk_score: RiskScore = risk_val  # type: ignore[assignment]

        return self._guardrails.build_validated_plan(
            vendor_id=packet.vendor_id,
            tenant_id=packet.tenant_id,
            requester_id=packet.requester_id,
            action_type=str(best_row["action_type"]),
            risk_score=risk_score,
            rationale=str(best_row["rationale"]),
            mitigations=mitigations,
            citations=packet.citations,
            raw_text=packet.raw_text,
            engine_source="primary",
            dry_run=dry_run,
        )
