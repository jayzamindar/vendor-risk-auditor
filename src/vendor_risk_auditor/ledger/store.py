"""Thread-safe SQLite WAL audit ledger with write-only per-op FileLock."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
import sqlite3
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from filelock import FileLock

from vendor_risk_auditor.ledger.metrics import InMemoryAuditMetrics
from vendor_risk_auditor.models.audit import (
    HITLCheckpoint,
    LedgerEventType,
    PrincipalRecord,
    PrincipalRole,
)
from vendor_risk_auditor.models.remediation import MAX_PLAN_TTL_SECONDS, AuditPlan
from vendor_risk_auditor.models.telemetry import normalize_nfkc, validate_safe_identifier
from vendor_risk_auditor.observability import ObservabilityManager

_logger = logging.getLogger(__name__)
_GENESIS_HASH = "0" * 64
_MIN_SUPPORTED_SCHEMA_VERSION = 1
_SCHEMA_VERSION = 5
_AUDIT_LOG_DATE_RE = re.compile(r"^audit-(\d{4}-\d{2}-\d{2})(?:\.(\d+))?\.jsonl$")


def compute_hmac_key_id(secret: str) -> str:
    """Return a non-secret 8-char key-epoch identifier for a signing secret."""
    if not secret:
        return ""
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()[:8]


class AuditLedgerStore:
    """SQLite WAL audit ledger preserving lock-free MVCC reads."""

    def __init__(
        self,
        db_path: Path = Path("data/vendor_ledger.db"),
        audit_log_dir: Path = Path("audit_logs"),
        filelock_timeout_sec: float = 10.0,
        signing_secret: str = "",
        previous_signing_secret: str = "",
        *,
        audit_log_max_file_bytes: int = 50 * 1024 * 1024,
        audit_log_max_retention_days: int = 30,
        audit_log_max_total_bytes: int = 500 * 1024 * 1024,
        wal_checkpoint_max_bytes: int = 50 * 1024 * 1024,
        observability: ObservabilityManager | None = None,
    ) -> None:
        self._db_path = db_path
        self._lock_path = db_path.with_suffix(".db.lock")
        self._audit_log_dir = audit_log_dir
        self._filelock_timeout_sec = filelock_timeout_sec
        self._signing_secret = signing_secret
        self._previous_signing_secret = (
            previous_signing_secret if previous_signing_secret != signing_secret else ""
        )
        self._audit_log_max_file_bytes = max(1024, audit_log_max_file_bytes)
        self._audit_log_max_retention_days = max(1, audit_log_max_retention_days)
        self._audit_log_max_total_bytes = max(1024, audit_log_max_total_bytes)
        self._wal_checkpoint_max_bytes = max(1024, wal_checkpoint_max_bytes)
        self._observability = observability
        self._metrics = InMemoryAuditMetrics()
        self._ledger_integrity_ok = True
        self._ledger_integrity_error: str | None = None
        self._init_schema()
        self.verify_decision_ledger_chain()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _write_lock(self) -> FileLock:
        """Instantiate per-operation FileLock to avoid cross-thread FD conflicts."""
        return FileLock(str(self._lock_path), timeout=self._filelock_timeout_sec)

    def _init_schema(self) -> None:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._audit_log_dir.mkdir(parents=True, exist_ok=True)
        with self._write_lock():
            conn = self._connect()
            try:
                version_row = conn.execute("PRAGMA user_version;").fetchone()
                current_version = int(version_row[0]) if version_row else 0
                if current_version > _SCHEMA_VERSION:
                    raise RuntimeError(
                        f"Unsupported future DB schema version {current_version} "
                        f"(max supported {_SCHEMA_VERSION})."
                    )
                if current_version < _SCHEMA_VERSION:
                    conn.execute("BEGIN IMMEDIATE;")
                    try:
                        conn.execute(
                            """
                            CREATE TABLE IF NOT EXISTS audit_plans (
                                plan_id TEXT PRIMARY KEY,
                                tenant_id TEXT NOT NULL,
                                vendor_id TEXT NOT NULL,
                                requester_id TEXT NOT NULL,
                                action_type TEXT NOT NULL,
                                risk_score INTEGER NOT NULL,
                                quarantined INTEGER NOT NULL,
                                quarantine_reason TEXT,
                                plan_digest TEXT NOT NULL,
                                plan_signature TEXT NOT NULL,
                                payload_json TEXT NOT NULL,
                                issued_at TEXT NOT NULL,
                                expires_at TEXT NOT NULL
                            )
                            """
                        )
                        conn.execute(
                            """
                            CREATE TABLE IF NOT EXISTS decision_ledger (
                                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                                tenant_id TEXT NOT NULL,
                                principal_id TEXT NOT NULL,
                                event_type TEXT NOT NULL CHECK (event_type IN (
                                    'PLAN_CREATED', 'CHECKPOINT_PAUSED', 'APPROVED',
                                    'REJECTED', 'EXPIRED', 'QUARANTINED',
                                    'CAS_CONFLICT', 'POLICY_INVALIDATED'
                                )),
                                plan_id TEXT NOT NULL,
                                plan_digest TEXT NOT NULL,
                                policy_version_hash TEXT NOT NULL,
                                payload_json TEXT NOT NULL,
                                prev_hash TEXT NOT NULL,
                                entry_hash TEXT NOT NULL,
                                entry_hmac TEXT NOT NULL,
                                hmac_key_id TEXT NOT NULL DEFAULT '',
                                created_at_ms INTEGER NOT NULL
                            )
                            """
                        )
                        conn.execute(
                            """
                            CREATE TRIGGER IF NOT EXISTS trg_decision_ledger_no_update
                            BEFORE UPDATE ON decision_ledger
                            BEGIN
                                SELECT RAISE(ABORT, 'decision_ledger is append-only');
                            END
                            """
                        )
                        conn.execute(
                            """
                            CREATE TRIGGER IF NOT EXISTS trg_decision_ledger_no_delete
                            BEFORE DELETE ON decision_ledger
                            BEGIN
                                SELECT RAISE(ABORT, 'decision_ledger is append-only');
                            END
                            """
                        )
                        if current_version < 2:
                            conn.execute(
                                """
                                CREATE TABLE IF NOT EXISTS api_principals (
                                    principal_id TEXT PRIMARY KEY,
                                    tenant_id TEXT NOT NULL,
                                    roles_json TEXT NOT NULL,
                                    key_hash TEXT NOT NULL UNIQUE,
                                    created_at_ms INTEGER NOT NULL,
                                    revoked_at_ms INTEGER,
                                    expires_at_ms INTEGER
                                )
                                """
                            )
                            conn.execute(
                                """
                                CREATE INDEX IF NOT EXISTS idx_api_principals_tenant
                                ON api_principals(tenant_id)
                                """
                            )
                            conn.execute(
                                """
                                CREATE TABLE IF NOT EXISTS hitl_checkpoints (
                                    checkpoint_id TEXT PRIMARY KEY,
                                    plan_id TEXT NOT NULL,
                                    tenant_id TEXT NOT NULL,
                                    requester_id TEXT NOT NULL,
                                    reviewer_id TEXT NOT NULL,
                                    policy_version_hash TEXT NOT NULL,
                                    approval_token_hash TEXT NOT NULL,
                                    checkpoint_signature TEXT NOT NULL,
                                    expires_at_ms INTEGER NOT NULL,
                                    consumed_at_ms INTEGER
                                )
                                """
                            )
                            conn.execute(
                                """
                                CREATE INDEX IF NOT EXISTS idx_hitl_checkpoints_plan
                                ON hitl_checkpoints(plan_id, tenant_id)
                                """
                            )
                        if current_version < 3:
                            conn.execute(
                                """
                                CREATE INDEX IF NOT EXISTS idx_hitl_checkpoints_expires
                                ON hitl_checkpoints(expires_at_ms)
                                """
                            )
                            conn.execute(
                                """
                                CREATE TABLE IF NOT EXISTS rag_chunks_meta (
                                    chunk_id TEXT PRIMARY KEY,
                                    tenant_id TEXT NOT NULL,
                                    page_number INTEGER NOT NULL,
                                    chunk_sha256 TEXT NOT NULL,
                                    canonical_text TEXT NOT NULL,
                                    embedding_json TEXT NOT NULL
                                )
                                """
                            )
                            conn.execute(
                                """
                                CREATE VIRTUAL TABLE IF NOT EXISTS rag_chunks_fts USING fts5(
                                    chunk_id UNINDEXED,
                                    tenant_id UNINDEXED,
                                    canonical_text
                                )
                                """
                            )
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
                                    tenant_id, embedding_model_id, policy_version_hash
                                )
                                """
                            )
                            conn.execute(
                                """
                                CREATE INDEX IF NOT EXISTS idx_semantic_cache_expires
                                ON semantic_cache(expires_at_ms)
                                """
                            )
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
                        if current_version < 4:
                            cols = {
                                str(r["name"])
                                for r in conn.execute("PRAGMA table_info(decision_ledger);")
                            }
                            if "hmac_key_id" not in cols:
                                conn.execute(
                                    "ALTER TABLE decision_ledger "
                                    "ADD COLUMN hmac_key_id TEXT NOT NULL DEFAULT '';"
                                )
                        if current_version < 5:
                            p_cols = {
                                str(r["name"])
                                for r in conn.execute("PRAGMA table_info(api_principals);")
                            }
                            if "expires_at_ms" not in p_cols:
                                conn.execute(
                                    "ALTER TABLE api_principals ADD COLUMN expires_at_ms INTEGER;"
                                )
                        conn.execute(f"PRAGMA user_version = {_SCHEMA_VERSION};")
                        conn.execute("COMMIT;")
                    except Exception:
                        conn.execute("ROLLBACK;")
                        raise
            finally:
                conn.close()

    def _append_ledger_entry_tx(
        self,
        conn: sqlite3.Connection,
        *,
        tenant_id: str,
        principal_id: str,
        event_type: LedgerEventType,
        plan_id: str,
        plan_digest: str,
        policy_version_hash: str,
        payload: dict[str, Any],
        now_ms: int,
    ) -> None:
        """Append a hash-chained and HMAC-sealed entry inside an active BEGIN IMMEDIATE tx."""
        ledger_payload = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        prev_row = conn.execute(
            "SELECT entry_hash FROM decision_ledger ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev_hash = str(prev_row["entry_hash"]) if prev_row else _GENESIS_HASH
        canonical_entry = json.dumps(
            {
                "created_at_ms": now_ms,
                "event_type": event_type,
                "payload_json": ledger_payload,
                "plan_digest": plan_digest,
                "plan_id": plan_id,
                "policy_version_hash": policy_version_hash,
                "principal_id": principal_id,
                "tenant_id": tenant_id,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        entry_hash = hashlib.sha256(f"{prev_hash}{canonical_entry}".encode()).hexdigest()
        hmac_key_id = compute_hmac_key_id(self._signing_secret)
        entry_hmac = hmac.new(
            self._signing_secret.encode("utf-8"),
            f"ledger-v1:{entry_hash}".encode(),
            hashlib.sha256,
        ).hexdigest()

        conn.execute(
            """
            INSERT INTO decision_ledger (
                tenant_id, principal_id, event_type, plan_id, plan_digest,
                policy_version_hash, payload_json, prev_hash, entry_hash,
                entry_hmac, hmac_key_id, created_at_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                tenant_id,
                principal_id,
                event_type,
                plan_id,
                plan_digest,
                policy_version_hash,
                ledger_payload,
                prev_hash,
                entry_hash,
                entry_hmac,
                hmac_key_id,
                now_ms,
            ),
        )

    def record_plan_idempotent(
        self,
        plan: AuditPlan,
        *,
        policy_version_hash: str = _GENESIS_HASH,
    ) -> tuple[dict[str, Any], bool]:
        """Persist AuditPlan idempotently; returns (plan_dict, created)."""
        if plan.risk_score >= 3 and not plan.quarantined:
            chain_ok, _ = self.verify_decision_ledger_chain()
            if not chain_ok:
                plan = plan.model_copy(
                    update={
                        "quarantined": True,
                        "quarantine_reason": "LEDGER_INTEGRITY_VIOLATION",
                    }
                )

        event_type: LedgerEventType = "QUARANTINED" if plan.quarantined else "PLAN_CREATED"
        now_ms = int(datetime.now(UTC).timestamp() * 1000)
        plan_dict = plan.model_dump(mode="json")
        plan_json = json.dumps(plan_dict, sort_keys=True, ensure_ascii=False)

        with self._write_lock():
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    existing = conn.execute(
                        "SELECT payload_json FROM audit_plans WHERE plan_id = ?",
                        (plan.plan_id,),
                    ).fetchone()
                    if existing is not None:
                        conn.execute("COMMIT;")
                        loaded = json.loads(str(existing["payload_json"]))
                        return (loaded if isinstance(loaded, dict) else plan_dict), False

                    conn.execute(
                        """
                        INSERT INTO audit_plans (
                            plan_id, tenant_id, vendor_id, requester_id, action_type,
                            risk_score, quarantined, quarantine_reason, plan_digest,
                            plan_signature, payload_json, issued_at, expires_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            plan.plan_id,
                            plan.tenant_id,
                            plan.vendor_id,
                            plan.requester_id,
                            plan.action_type,
                            plan.risk_score,
                            1 if plan.quarantined else 0,
                            plan.quarantine_reason,
                            plan.plan_digest,
                            plan.plan_signature,
                            plan_json,
                            plan.issued_at.isoformat(),
                            plan.expires_at.isoformat(),
                        ),
                    )
                    self._append_ledger_entry_tx(
                        conn,
                        tenant_id=plan.tenant_id,
                        principal_id=plan.requester_id,
                        event_type=event_type,
                        plan_id=plan.plan_id,
                        plan_digest=plan.plan_digest,
                        policy_version_hash=policy_version_hash,
                        payload={
                            "action_type": plan.action_type,
                            "quarantined": plan.quarantined,
                            "quarantine_reason": plan.quarantine_reason,
                            "risk_score": plan.risk_score,
                            "vendor_id": plan.vendor_id,
                        },
                        now_ms=now_ms,
                    )
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()

        self._metrics.record(
            tenant_id=plan.tenant_id,
            vendor_id=plan.vendor_id,
            risk_score=plan.risk_score,
            quarantined=plan.quarantined,
        )
        if self._observability is not None:
            self._observability.record_packet_processed(
                tenant_id=plan.tenant_id,
                risk_score=plan.risk_score,
                quarantined=plan.quarantined,
            )

        self._append_daily_jsonl(
            {
                "event_type": event_type,
                "plan_id": plan.plan_id,
                "tenant_id": plan.tenant_id,
                "vendor_id": plan.vendor_id,
                "risk_score": plan.risk_score,
                "quarantined": plan.quarantined,
                "recorded_at": datetime.now(UTC).isoformat(),
            }
        )
        return plan_dict, True

    def record_plan(
        self,
        plan: AuditPlan,
        *,
        policy_version_hash: str = _GENESIS_HASH,
    ) -> None:
        """Persist AuditPlan and append a hash-chained decision_ledger entry."""
        self.record_plan_idempotent(plan, policy_version_hash=policy_version_hash)

    def register_principal(
        self,
        *,
        principal_id: str,
        tenant_id: str,
        roles: tuple[PrincipalRole, ...],
        raw_key: str,
        expires_at_ms: int | None = None,
    ) -> PrincipalRecord:
        """Register an API principal with SHA-256 hashed X-Principal-Key."""
        safe_principal = validate_safe_identifier(principal_id, "principal_id")
        safe_tenant = validate_safe_identifier(tenant_id, "tenant_id")
        key_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
        now_ms = int(datetime.now(UTC).timestamp() * 1000)

        with self._write_lock():
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO api_principals (
                            principal_id, tenant_id, roles_json, key_hash,
                            created_at_ms, revoked_at_ms, expires_at_ms
                        ) VALUES (?, ?, ?, ?, ?, NULL, ?)
                        """,
                        (
                            safe_principal,
                            safe_tenant,
                            json.dumps(list(roles)),
                            key_hash,
                            now_ms,
                            expires_at_ms,
                        ),
                    )
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()

        return PrincipalRecord(
            principal_id=safe_principal,
            tenant_id=safe_tenant,
            roles=roles,
            key_hash=key_hash,
            created_at_ms=now_ms,
            revoked_at_ms=None,
            expires_at_ms=expires_at_ms,
        )

    def authenticate_principal(self, raw_key: str) -> PrincipalRecord | None:
        """Lock-free MVCC lookup of an active, non-expired principal by X-Principal-Key."""
        if not raw_key:
            return None
        presented_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
        now_ms = int(datetime.now(UTC).timestamp() * 1000)
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT principal_id, tenant_id, roles_json, key_hash,
                       created_at_ms, revoked_at_ms, expires_at_ms
                FROM api_principals
                WHERE key_hash = ?
                  AND revoked_at_ms IS NULL
                  AND (expires_at_ms IS NULL OR expires_at_ms > ?)
                """,
                (presented_hash, now_ms),
            ).fetchone()
            if row is None:
                return None
            if not hmac.compare_digest(str(row["key_hash"]), presented_hash):
                return None
            exp_val = row["expires_at_ms"]
            if exp_val is not None and now_ms >= int(exp_val):
                return None
            roles_list = json.loads(str(row["roles_json"]))
            return PrincipalRecord(
                principal_id=str(row["principal_id"]),
                tenant_id=str(row["tenant_id"]),
                roles=tuple(roles_list),
                key_hash=str(row["key_hash"]),
                created_at_ms=int(row["created_at_ms"]),
                revoked_at_ms=row["revoked_at_ms"],
                expires_at_ms=int(exp_val) if exp_val is not None else None,
            )
        finally:
            conn.close()

    def _sign_checkpoint(self, payload: dict[str, Any]) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hmac.new(
            self._signing_secret.encode("utf-8"),
            canonical.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def create_hitl_checkpoint(
        self,
        *,
        plan: AuditPlan,
        reviewer_id: str,
        policy_version_hash: str,
        ttl_seconds: int = MAX_PLAN_TTL_SECONDS,
    ) -> tuple[HITLCheckpoint, str]:
        """Persist a signed HITL checkpoint for Tier 3+ pause and return raw approval token."""
        safe_reviewer = validate_safe_identifier(reviewer_id, "reviewer_id")
        if normalize_nfkc(safe_reviewer).casefold() == normalize_nfkc(plan.requester_id).casefold():
            raise ValueError("Separation of Duties violation: reviewer_id == requester_id.")

        bounded_ttl = max(1, min(ttl_seconds, MAX_PLAN_TTL_SECONDS))
        now_ms = int(datetime.now(UTC).timestamp() * 1000)
        expires_at_ms = now_ms + bounded_ttl * 1000
        checkpoint_id = f"chk-{uuid.uuid4().hex[:16]}"
        approval_token = secrets.token_urlsafe(32)
        approval_token_hash = hashlib.sha256(approval_token.encode("utf-8")).hexdigest()

        sign_body = {
            "approval_token_hash": approval_token_hash,
            "checkpoint_id": checkpoint_id,
            "expires_at_ms": expires_at_ms,
            "plan_id": plan.plan_id,
            "policy_version_hash": policy_version_hash,
            "requester_id": plan.requester_id,
            "reviewer_id": safe_reviewer,
            "tenant_id": plan.tenant_id,
        }
        checkpoint_signature = self._sign_checkpoint(sign_body)

        checkpoint = HITLCheckpoint(
            checkpoint_id=checkpoint_id,
            plan_id=plan.plan_id,
            tenant_id=plan.tenant_id,
            requester_id=plan.requester_id,
            reviewer_id=safe_reviewer,
            policy_version_hash=policy_version_hash,
            approval_token_hash=approval_token_hash,
            checkpoint_signature=checkpoint_signature,
            expires_at_ms=expires_at_ms,
            consumed_at_ms=None,
        )

        with self._write_lock():
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    conn.execute(
                        """
                        INSERT INTO hitl_checkpoints (
                            checkpoint_id, plan_id, tenant_id, requester_id, reviewer_id,
                            policy_version_hash, approval_token_hash, checkpoint_signature,
                            expires_at_ms, consumed_at_ms
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                        """,
                        (
                            checkpoint.checkpoint_id,
                            checkpoint.plan_id,
                            checkpoint.tenant_id,
                            checkpoint.requester_id,
                            checkpoint.reviewer_id,
                            checkpoint.policy_version_hash,
                            checkpoint.approval_token_hash,
                            checkpoint.checkpoint_signature,
                            checkpoint.expires_at_ms,
                        ),
                    )
                    self._append_ledger_entry_tx(
                        conn,
                        tenant_id=plan.tenant_id,
                        principal_id=plan.requester_id,
                        event_type="CHECKPOINT_PAUSED",
                        plan_id=plan.plan_id,
                        plan_digest=plan.plan_digest or _GENESIS_HASH,
                        policy_version_hash=policy_version_hash,
                        payload={
                            "checkpoint_id": checkpoint.checkpoint_id,
                            "reviewer_id": safe_reviewer,
                        },
                        now_ms=now_ms,
                    )
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()

        return checkpoint, approval_token

    def resume_hitl_checkpoint(
        self,
        *,
        plan_id: str,
        checkpoint_id: str,
        tenant_id: str,
        caller_reviewer_id: str,
        approval_token: str,
        current_policy_version_hash: str,
        now_ms: int | None = None,
    ) -> tuple[bool, str]:
        """Atomically verify SoD, policy hash, HMAC, and consume HITL checkpoint via CAS."""
        reviewer_norm = normalize_nfkc(caller_reviewer_id)
        if not reviewer_norm:
            return False, "INVALID_REVIEWER"

        chain_ok, _ = self.verify_decision_ledger_chain()
        if not chain_ok:
            return False, "LEDGER_INTEGRITY_VIOLATION"

        presented_token_hash = hashlib.sha256(approval_token.encode("utf-8")).hexdigest()
        effective_now_ms = (
            now_ms if now_ms is not None else int(datetime.now(UTC).timestamp() * 1000)
        )

        with self._write_lock():
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    row = conn.execute(
                        """
                        SELECT checkpoint_id, plan_id, tenant_id, requester_id, reviewer_id,
                               policy_version_hash, approval_token_hash, checkpoint_signature,
                               expires_at_ms, consumed_at_ms
                        FROM hitl_checkpoints
                        WHERE checkpoint_id = ? AND plan_id = ? AND tenant_id = ?
                        """,
                        (checkpoint_id, plan_id, tenant_id),
                    ).fetchone()
                    if row is None:
                        conn.execute("COMMIT;")
                        return False, "NOT_FOUND"

                    plan_row = conn.execute(
                        "SELECT plan_digest FROM audit_plans WHERE plan_id = ? AND tenant_id = ?",
                        (plan_id, tenant_id),
                    ).fetchone()
                    plan_digest = str(plan_row["plan_digest"]) if plan_row else _GENESIS_HASH

                    sign_payload = {
                        "approval_token_hash": str(row["approval_token_hash"]),
                        "checkpoint_id": str(row["checkpoint_id"]),
                        "expires_at_ms": int(row["expires_at_ms"]),
                        "plan_id": str(row["plan_id"]),
                        "policy_version_hash": str(row["policy_version_hash"]),
                        "requester_id": str(row["requester_id"]),
                        "reviewer_id": str(row["reviewer_id"]),
                        "tenant_id": str(row["tenant_id"]),
                    }
                    canonical_chk = json.dumps(
                        sign_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
                    )
                    candidate_secrets = [self._signing_secret]
                    if self._previous_signing_secret:
                        candidate_secrets.append(self._previous_signing_secret)
                    sig_ok = any(
                        hmac.compare_digest(
                            str(row["checkpoint_signature"]),
                            hmac.new(
                                secret.encode("utf-8"),
                                canonical_chk.encode("utf-8"),
                                hashlib.sha256,
                            ).hexdigest(),
                        )
                        for secret in candidate_secrets
                    )
                    if not sig_ok:
                        conn.execute("COMMIT;")
                        return False, "INVALID_CHECKPOINT_SIGNATURE"

                    requester_norm = normalize_nfkc(str(row["requester_id"]))
                    stored_reviewer_norm = normalize_nfkc(str(row["reviewer_id"]))
                    if (
                        reviewer_norm.casefold() == requester_norm.casefold()
                        or reviewer_norm.casefold() != stored_reviewer_norm.casefold()
                    ):
                        conn.execute("COMMIT;")
                        return False, "SOD_OR_PRINCIPAL_MISMATCH"

                    if not hmac.compare_digest(
                        str(row["approval_token_hash"]), presented_token_hash
                    ):
                        conn.execute("COMMIT;")
                        return False, "INVALID_APPROVAL_TOKEN"

                    if str(row["policy_version_hash"]) != current_policy_version_hash:
                        self._append_ledger_entry_tx(
                            conn,
                            tenant_id=tenant_id,
                            principal_id=reviewer_norm,
                            event_type="POLICY_INVALIDATED",
                            plan_id=plan_id,
                            plan_digest=plan_digest,
                            policy_version_hash=current_policy_version_hash,
                            payload={"checkpoint_id": checkpoint_id},
                            now_ms=effective_now_ms,
                        )
                        conn.execute("COMMIT;")
                        return False, "POLICY_INVALIDATED"

                    cursor = conn.execute(
                        """
                        UPDATE hitl_checkpoints
                        SET consumed_at_ms = ?
                        WHERE plan_id = ?
                          AND checkpoint_id = ?
                          AND tenant_id = ?
                          AND approval_token_hash = ?
                          AND consumed_at_ms IS NULL
                          AND ? < expires_at_ms
                        """,
                        (
                            effective_now_ms,
                            plan_id,
                            checkpoint_id,
                            tenant_id,
                            presented_token_hash,
                            effective_now_ms,
                        ),
                    )
                    if cursor.rowcount != 1:
                        failure_event: LedgerEventType = (
                            "EXPIRED"
                            if effective_now_ms >= int(row["expires_at_ms"])
                            else "CAS_CONFLICT"
                        )
                        self._append_ledger_entry_tx(
                            conn,
                            tenant_id=tenant_id,
                            principal_id=reviewer_norm,
                            event_type=failure_event,
                            plan_id=plan_id,
                            plan_digest=plan_digest,
                            policy_version_hash=current_policy_version_hash,
                            payload={"checkpoint_id": checkpoint_id},
                            now_ms=effective_now_ms,
                        )
                        conn.execute("COMMIT;")
                        return False, failure_event

                    self._append_ledger_entry_tx(
                        conn,
                        tenant_id=tenant_id,
                        principal_id=reviewer_norm,
                        event_type="APPROVED",
                        plan_id=plan_id,
                        plan_digest=plan_digest,
                        policy_version_hash=current_policy_version_hash,
                        payload={"checkpoint_id": checkpoint_id},
                        now_ms=effective_now_ms,
                    )
                    conn.execute("COMMIT;")
                    return True, "APPROVED"
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()

    def _select_daily_jsonl_target(self, date_str: str, line_bytes: int) -> Path:
        """Select active daily JSONL file respecting the per-file size ceiling."""
        base_file = self._audit_log_dir / f"audit-{date_str}.jsonl"
        if not base_file.exists():
            return base_file
        if base_file.stat().st_size + line_bytes <= self._audit_log_max_file_bytes:
            return base_file
        idx = 1
        while True:
            candidate = self._audit_log_dir / f"audit-{date_str}.{idx}.jsonl"
            if (
                not candidate.exists()
                or candidate.stat().st_size + line_bytes <= self._audit_log_max_file_bytes
            ):
                return candidate
            idx += 1

    def _prune_audit_logs_locked(
        self,
        *,
        active_file: Path | None = None,
        now: datetime | None = None,
    ) -> list[Path]:
        """Prune JSONL logs exceeding retention days or cumulative size cap."""
        effective_now = now or datetime.now(UTC)
        cutoff_date = (effective_now - timedelta(days=self._audit_log_max_retention_days)).date()
        pruned: list[Path] = []
        remaining: list[tuple[str, int, Path]] = []

        for path in sorted(self._audit_log_dir.glob("audit-*.jsonl")):
            if active_file is not None and path.resolve() == active_file.resolve():
                remaining.append((effective_now.strftime("%Y-%m-%d"), path.stat().st_size, path))
                continue
            match = _AUDIT_LOG_DATE_RE.match(path.name)
            if not match:
                continue
            file_date_str = match.group(1)
            try:
                file_date = datetime.strptime(file_date_str, "%Y-%m-%d").date()
            except ValueError:
                continue
            if file_date < cutoff_date:
                path.unlink(missing_ok=True)
                pruned.append(path)
            else:
                seq_num = int(match.group(2)) if match.group(2) else 0
                remaining.append((f"{file_date_str}-{seq_num:06d}", path.stat().st_size, path))

        total_bytes = sum(item[1] for item in remaining)
        if total_bytes > self._audit_log_max_total_bytes:
            remaining.sort(key=lambda item: item[0])
            for _, size_bytes, path in remaining:
                if total_bytes <= self._audit_log_max_total_bytes:
                    break
                if active_file is not None and path.resolve() == active_file.resolve():
                    continue
                path.unlink(missing_ok=True)
                pruned.append(path)
                total_bytes -= size_bytes

        return pruned

    def prune_audit_logs(self, *, now: datetime | None = None) -> list[Path]:
        """Enforce 30-day / 500MB JSONL retention pruning under FileLock."""
        with self._write_lock():
            return self._prune_audit_logs_locked(now=now)

    def _append_daily_jsonl(
        self,
        record: dict[str, Any],
        *,
        now: datetime | None = None,
    ) -> Path:
        effective_now = now or datetime.now(UTC)
        date_str = effective_now.strftime("%Y-%m-%d")
        line = json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n"
        line_bytes = len(line.encode("utf-8"))
        with self._write_lock():
            log_file = self._select_daily_jsonl_target(date_str, line_bytes)
            with log_file.open("a", encoding="utf-8") as handle:
                handle.write(line)
            self._prune_audit_logs_locked(active_file=log_file, now=effective_now)
            return log_file

    def get_plan(self, plan_id: str, tenant_id: str) -> dict[str, Any] | None:
        """Lock-free MVCC read scoped strictly by tenant_id."""
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT payload_json FROM audit_plans WHERE plan_id = ? AND tenant_id = ?",
                (plan_id, tenant_id),
            ).fetchone()
            if row is None:
                return None
            loaded = json.loads(str(row["payload_json"]))
            return loaded if isinstance(loaded, dict) else None
        finally:
            conn.close()

    def count_plans(self, tenant_id: str) -> int:
        """Lock-free MVCC count of stored audit plans for a tenant."""
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM audit_plans WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
            return int(row["cnt"]) if row else 0
        finally:
            conn.close()

    def revoke_principal(self, principal_id: str) -> bool:
        """Revoke an API principal by setting revoked_at_ms."""
        safe_principal = validate_safe_identifier(principal_id, "principal_id")
        now_ms = int(datetime.now(UTC).timestamp() * 1000)
        with self._write_lock():
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    cur = conn.execute(
                        """
                        UPDATE api_principals
                        SET revoked_at_ms = ?
                        WHERE principal_id = ? AND revoked_at_ms IS NULL
                        """,
                        (now_ms, safe_principal),
                    )
                    conn.execute("COMMIT;")
                    return cur.rowcount == 1
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()

    def get_audit_summary(self, tenant_id: str) -> dict[str, Any]:
        """Lock-free MVCC tenant-scoped cumulative TPRM audit summary."""
        conn = self._connect()
        try:
            plan_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_plans,
                    COALESCE(
                        SUM(CASE WHEN quarantined = 1 THEN 1 ELSE 0 END), 0
                    ) AS quarantined_count,
                    COALESCE(SUM(CASE WHEN risk_score >= 4 THEN 1 ELSE 0 END), 0) AS high_risk_count
                FROM audit_plans
                WHERE tenant_id = ?
                """,
                (tenant_id,),
            ).fetchone()
            ledger_row = conn.execute(
                "SELECT COUNT(*) AS ledger_entries FROM decision_ledger WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
            return {
                "tenant_id": tenant_id,
                "total_plans": int(plan_row["total_plans"]) if plan_row else 0,
                "quarantined_count": int(plan_row["quarantined_count"]) if plan_row else 0,
                "high_risk_count": int(plan_row["high_risk_count"]) if plan_row else 0,
                "ledger_entries": int(ledger_row["ledger_entries"]) if ledger_row else 0,
            }
        finally:
            conn.close()

    def wal_checkpoint_passive(self) -> None:
        """Execute periodic PRAGMA wal_checkpoint(PASSIVE) under write FileLock."""
        with self._write_lock():
            conn = self._connect()
            try:
                conn.execute("PRAGMA wal_checkpoint(PASSIVE);")
            finally:
                conn.close()

    def wal_checkpoint_truncate(self) -> None:
        """Execute PRAGMA wal_checkpoint(TRUNCATE) under write FileLock."""
        with self._write_lock():
            conn = self._connect()
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            finally:
                conn.close()

    def wal_checkpoint_if_needed(self) -> str:
        """Run TRUNCATE if *.db-wal exceeds threshold, otherwise PASSIVE."""
        wal_path = Path(f"{self._db_path}-wal")
        if wal_path.exists() and wal_path.stat().st_size > self._wal_checkpoint_max_bytes:
            self.wal_checkpoint_truncate()
            return "TRUNCATE"
        self.wal_checkpoint_passive()
        return "PASSIVE"

    def get_in_memory_metrics(self, tenant_id: str | None = None) -> dict[str, int]:
        """Return thread-safe in-memory TPRM audit ledger metrics snapshot."""
        return self._metrics.snapshot(tenant_id=tenant_id)

    def verify_decision_ledger_chain(self) -> tuple[bool, str | None]:
        """Verify SHA-256 hash chain, seq continuity, and HMAC-SHA256 on decision_ledger."""
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT seq, tenant_id, principal_id, event_type, plan_id, plan_digest,
                       policy_version_hash, payload_json, prev_hash, entry_hash,
                       entry_hmac, hmac_key_id, created_at_ms
                FROM decision_ledger
                ORDER BY seq ASC
                """
            ).fetchall()
        finally:
            conn.close()

        active_keys: dict[str, str] = {}
        for secret in (self._signing_secret, self._previous_signing_secret):
            key_id = compute_hmac_key_id(secret)
            if key_id or secret == "":
                active_keys[key_id] = secret

        expected_seq = 1
        expected_prev_hash = _GENESIS_HASH
        for row in rows:
            seq = int(row["seq"])
            if seq != expected_seq:
                reason = f"SEQ_GAP_AT_{expected_seq}_GOT_{seq}"
                self._record_integrity_failure(reason)
                return False, reason

            if str(row["prev_hash"]) != expected_prev_hash:
                reason = f"PREV_HASH_MISMATCH_AT_SEQ_{seq}"
                self._record_integrity_failure(reason)
                return False, reason

            canonical_entry = json.dumps(
                {
                    "created_at_ms": int(row["created_at_ms"]),
                    "event_type": str(row["event_type"]),
                    "payload_json": str(row["payload_json"]),
                    "plan_digest": str(row["plan_digest"]),
                    "plan_id": str(row["plan_id"]),
                    "policy_version_hash": str(row["policy_version_hash"]),
                    "principal_id": str(row["principal_id"]),
                    "tenant_id": str(row["tenant_id"]),
                },
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            )
            recomputed_hash = hashlib.sha256(
                f"{expected_prev_hash}{canonical_entry}".encode()
            ).hexdigest()
            if not hmac.compare_digest(str(row["entry_hash"]), recomputed_hash):
                reason = f"ENTRY_HASH_MISMATCH_AT_SEQ_{seq}"
                self._record_integrity_failure(reason)
                return False, reason

            row_key_id = str(row["hmac_key_id"] or "")
            if row_key_id:
                if row_key_id in active_keys:
                    expected_hmac = hmac.new(
                        active_keys[row_key_id].encode("utf-8"),
                        f"ledger-v1:{recomputed_hash}".encode(),
                        hashlib.sha256,
                    ).hexdigest()
                    if not hmac.compare_digest(str(row["entry_hmac"]), expected_hmac):
                        reason = f"ENTRY_HMAC_MISMATCH_AT_SEQ_{seq}"
                        self._record_integrity_failure(reason)
                        return False, reason
            else:
                # Legacy rows without hmac_key_id: verify against active/previous keys.
                candidate_secrets = [self._signing_secret]
                if self._previous_signing_secret:
                    candidate_secrets.append(self._previous_signing_secret)
                if not any(
                    hmac.compare_digest(
                        str(row["entry_hmac"]),
                        hmac.new(
                            secret.encode("utf-8"),
                            f"ledger-v1:{recomputed_hash}".encode(),
                            hashlib.sha256,
                        ).hexdigest(),
                    )
                    for secret in candidate_secrets
                ):
                    reason = f"ENTRY_HMAC_MISMATCH_AT_SEQ_{seq}"
                    self._record_integrity_failure(reason)
                    return False, reason

            expected_seq += 1
            expected_prev_hash = recomputed_hash

        self._ledger_integrity_ok = True
        self._ledger_integrity_error = None
        return True, None

    def _record_integrity_failure(self, reason: str) -> None:
        self._ledger_integrity_ok = False
        self._ledger_integrity_error = reason
        _logger.critical("LEDGER_INTEGRITY_VIOLATION detected: %s", reason)
        if self._observability is not None:
            self._observability.record_ledger_integrity_failure(reason=reason)

    def anchor_daily_chain_head(self, *, now: datetime | None = None) -> dict[str, Any]:
        """Anchor the current decision_ledger chain head into the daily JSONL log."""
        effective_now = now or datetime.now(UTC)
        conn = self._connect()
        try:
            head = conn.execute(
                """
                SELECT seq, entry_hash, entry_hmac, created_at_ms
                FROM decision_ledger
                ORDER BY seq DESC
                LIMIT 1
                """
            ).fetchone()
        finally:
            conn.close()

        anchor_record: dict[str, Any] = {
            "event_type": "CHAIN_HEAD_ANCHOR",
            "date": effective_now.strftime("%Y-%m-%d"),
            "seq": int(head["seq"]) if head else 0,
            "entry_hash": str(head["entry_hash"]) if head else _GENESIS_HASH,
            "entry_hmac": str(head["entry_hmac"]) if head else "",
            "anchored_at": effective_now.isoformat(),
        }
        self._append_daily_jsonl(anchor_record, now=effective_now)
        return anchor_record

    def sweep_expired_records(self, *, now_ms: int | None = None) -> dict[str, int]:
        """Emit EXPIRED ledger events for unconsumed expired checkpoints and prune TTL rows."""
        effective_now_ms = (
            now_ms if now_ms is not None else int(datetime.now(UTC).timestamp() * 1000)
        )
        with self._write_lock():
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    expired_rows = conn.execute(
                        """
                        SELECT checkpoint_id, plan_id, tenant_id, requester_id,
                               policy_version_hash
                        FROM hitl_checkpoints
                        WHERE consumed_at_ms IS NULL AND expires_at_ms <= ?
                        """,
                        (effective_now_ms,),
                    ).fetchall()

                    for row in expired_rows:
                        plan_row = conn.execute(
                            "SELECT plan_digest FROM audit_plans "
                            "WHERE plan_id = ? AND tenant_id = ?",
                            (str(row["plan_id"]), str(row["tenant_id"])),
                        ).fetchone()
                        plan_digest = str(plan_row["plan_digest"]) if plan_row else _GENESIS_HASH
                        self._append_ledger_entry_tx(
                            conn,
                            tenant_id=str(row["tenant_id"]),
                            principal_id=str(row["requester_id"]),
                            event_type="EXPIRED",
                            plan_id=str(row["plan_id"]),
                            plan_digest=plan_digest,
                            policy_version_hash=str(row["policy_version_hash"]),
                            payload={"checkpoint_id": str(row["checkpoint_id"])},
                            now_ms=effective_now_ms,
                        )

                    cur_chk = conn.execute(
                        "DELETE FROM hitl_checkpoints WHERE expires_at_ms <= ?",
                        (effective_now_ms,),
                    )
                    cur_cache = conn.execute(
                        "DELETE FROM semantic_cache WHERE expires_at_ms <= ?",
                        (effective_now_ms,),
                    )
                    cur_mem = conn.execute(
                        "DELETE FROM long_term_memories WHERE expires_at_ms <= ?",
                        (effective_now_ms,),
                    )
                    conn.execute("COMMIT;")
                    return {
                        "expired_checkpoints": int(len(expired_rows)),
                        "pruned_checkpoints": int(cur_chk.rowcount),
                        "expired_cache_entries": int(cur_cache.rowcount),
                        "expired_memories": int(cur_mem.rowcount),
                    }
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()
