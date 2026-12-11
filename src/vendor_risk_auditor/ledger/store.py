"""Thread-safe SQLite WAL audit ledger with write-only per-op FileLock."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from filelock import FileLock

from vendor_risk_auditor.models.audit import (
    HITLCheckpoint,
    LedgerEventType,
    PrincipalRecord,
    PrincipalRole,
)
from vendor_risk_auditor.models.remediation import MAX_PLAN_TTL_SECONDS, AuditPlan
from vendor_risk_auditor.models.telemetry import normalize_nfkc, validate_safe_identifier

_GENESIS_HASH = "0" * 64
_SCHEMA_VERSION = 2


class AuditLedgerStore:
    """SQLite WAL audit ledger preserving lock-free MVCC reads."""

    def __init__(
        self,
        db_path: Path = Path("data/vendor_ledger.db"),
        audit_log_dir: Path = Path("audit_logs"),
        filelock_timeout_sec: float = 10.0,
        signing_secret: str = "",
    ) -> None:
        self._db_path = db_path
        self._lock_path = db_path.with_suffix(".db.lock")
        self._audit_log_dir = audit_log_dir
        self._filelock_timeout_sec = filelock_timeout_sec
        self._signing_secret = signing_secret
        self._init_schema()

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
                                    revoked_at_ms INTEGER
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
                entry_hmac, created_at_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                            created_at_ms, revoked_at_ms
                        ) VALUES (?, ?, ?, ?, ?, NULL)
                        """,
                        (
                            safe_principal,
                            safe_tenant,
                            json.dumps(list(roles)),
                            key_hash,
                            now_ms,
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
        )

    def authenticate_principal(self, raw_key: str) -> PrincipalRecord | None:
        """Lock-free MVCC lookup of an active principal by X-Principal-Key."""
        if not raw_key:
            return None
        presented_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT principal_id, tenant_id, roles_json, key_hash,
                       created_at_ms, revoked_at_ms
                FROM api_principals
                WHERE key_hash = ? AND revoked_at_ms IS NULL
                """,
                (presented_hash,),
            ).fetchone()
            if row is None:
                return None
            if not hmac.compare_digest(str(row["key_hash"]), presented_hash):
                return None
            roles_list = json.loads(str(row["roles_json"]))
            return PrincipalRecord(
                principal_id=str(row["principal_id"]),
                tenant_id=str(row["tenant_id"]),
                roles=tuple(roles_list),
                key_hash=str(row["key_hash"]),
                created_at_ms=int(row["created_at_ms"]),
                revoked_at_ms=row["revoked_at_ms"],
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

                    expected_sig = self._sign_checkpoint(
                        {
                            "approval_token_hash": str(row["approval_token_hash"]),
                            "checkpoint_id": str(row["checkpoint_id"]),
                            "expires_at_ms": int(row["expires_at_ms"]),
                            "plan_id": str(row["plan_id"]),
                            "policy_version_hash": str(row["policy_version_hash"]),
                            "requester_id": str(row["requester_id"]),
                            "reviewer_id": str(row["reviewer_id"]),
                            "tenant_id": str(row["tenant_id"]),
                        }
                    )
                    if not hmac.compare_digest(str(row["checkpoint_signature"]), expected_sig):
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

    def _append_daily_jsonl(self, record: dict[str, Any]) -> None:
        date_str = datetime.now(UTC).strftime("%Y-%m-%d")
        log_file = self._audit_log_dir / f"audit-{date_str}.jsonl"
        line = json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n"
        with self._write_lock(), log_file.open("a", encoding="utf-8") as handle:
            handle.write(line)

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

    def wal_checkpoint_truncate(self) -> None:
        """Execute PRAGMA wal_checkpoint(TRUNCATE) under write FileLock."""
        with self._write_lock():
            conn = self._connect()
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            finally:
                conn.close()
