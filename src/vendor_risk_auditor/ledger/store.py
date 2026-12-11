"""Thread-safe SQLite WAL audit ledger with write-only per-op FileLock."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from filelock import FileLock

from vendor_risk_auditor.models.audit import LedgerEventType
from vendor_risk_auditor.models.remediation import AuditPlan

_GENESIS_HASH = "0" * 64
_SCHEMA_VERSION = 1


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
                        conn.execute(f"PRAGMA user_version = {_SCHEMA_VERSION};")
                        conn.execute("COMMIT;")
                    except Exception:
                        conn.execute("ROLLBACK;")
                        raise
            finally:
                conn.close()

    def record_plan(
        self,
        plan: AuditPlan,
        *,
        policy_version_hash: str = _GENESIS_HASH,
    ) -> None:
        """Persist AuditPlan and append a hash-chained decision_ledger entry."""
        event_type: LedgerEventType = "QUARANTINED" if plan.quarantined else "PLAN_CREATED"
        now_ms = int(datetime.now(UTC).timestamp() * 1000)
        plan_json = json.dumps(plan.model_dump(mode="json"), sort_keys=True, ensure_ascii=False)
        ledger_payload = json.dumps(
            {
                "action_type": plan.action_type,
                "quarantined": plan.quarantined,
                "quarantine_reason": plan.quarantine_reason,
                "risk_score": plan.risk_score,
                "vendor_id": plan.vendor_id,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )

        with self._write_lock():
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    existing = conn.execute(
                        "SELECT 1 FROM audit_plans WHERE plan_id = ?",
                        (plan.plan_id,),
                    ).fetchone()
                    if existing is not None:
                        conn.execute("COMMIT;")
                        return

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

                    prev_row = conn.execute(
                        "SELECT entry_hash FROM decision_ledger ORDER BY seq DESC LIMIT 1"
                    ).fetchone()
                    prev_hash = str(prev_row["entry_hash"]) if prev_row else _GENESIS_HASH
                    canonical_entry = json.dumps(
                        {
                            "created_at_ms": now_ms,
                            "event_type": event_type,
                            "payload_json": ledger_payload,
                            "plan_digest": plan.plan_digest,
                            "plan_id": plan.plan_id,
                            "policy_version_hash": policy_version_hash,
                            "principal_id": plan.requester_id,
                            "tenant_id": plan.tenant_id,
                        },
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=False,
                    )
                    entry_hash = hashlib.sha256(
                        f"{prev_hash}{canonical_entry}".encode()
                    ).hexdigest()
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
                            plan.tenant_id,
                            plan.requester_id,
                            event_type,
                            plan.plan_id,
                            plan.plan_digest,
                            policy_version_hash,
                            ledger_payload,
                            prev_hash,
                            entry_hash,
                            entry_hmac,
                            now_ms,
                        ),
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
