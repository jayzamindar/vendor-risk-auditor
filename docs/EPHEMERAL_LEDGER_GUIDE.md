# Ephemeral Ledger Architecture & Persistent Volume Synchronization Guide

## 1. Why Ephemeral Container Storage Is Unsafe for Audit Ledgers

Serverless container runtimes (AWS ECS Fargate, Azure Container Apps, Google Cloud Run) provision an ephemeral copy-on-write root filesystem that is **destroyed** whenever a revision scales to zero, restarts, or migrates hosts. Storing `data/vendor_ledger.db` (SQLite WAL) or `audit_logs/audit-YYYY-MM-DD.jsonl` on ephemeral container storage violates:
- **7-Year Decision Ledger Retention (`DECISION_LEDGER_RETENTION_DAYS=2555`)**
- **Tamper-Evident SHA-256 Hash-Chain Continuity** (`decision_ledger` + daily `anchor_daily_chain_head`)
- **HITL Interrupt/Resume Checkpointing** (`checkpoint_id` state across async reviewer approvals)
- **JSONL Rotation & Quotas** (`50MB`/file, `30`-day retention, `500MB` cumulative cap)

Accordingly, all production manifests enforce `readOnlyRootFilesystem: true` and mount external persistent storage at `/app/data` and `/app/audit_logs`.

## 2. Durable Storage Patterns

### Pattern A: Shared POSIX Network Volume (Recommended for Single-Active-Replica Serverless)
Mount a managed POSIX filesystem at `/app/data` and `/app/audit_logs`:
- **AWS:** Amazon EFS with `transitEncryption: ENABLED` and IAM/Access Point UID `10001:10001`.
- **Azure:** Azure Files (SMB/NFS) mounted to `/app/data` and `/app/audit_logs`.
- **GCP:** Cloud Filestore (NFS) or Cloud Storage FUSE (`gcsfuse.run.googleapis.com`).

**Concurrency & Locking Rules:**
- Pin `maxReplicas: 1` / `maxScale: "1"` (with `containerConcurrency: 20`) when using SQLite WAL over network filesystems, because SQLite WAL shared-memory (`-shm`) requires single-host POSIX `mmap` coherence.
- `AuditLedgerStore` serializes all writes through `filelock.FileLock` (`FILELOCK_TIMEOUT_SEC=10.0`) and `asyncio.to_thread()`, preserving non-blocking MVCC reads.
- On `SIGTERM`/`SIGINT`, `server_sse.py` executes `PRAGMA wal_checkpoint(TRUNCATE)` so all committed frames in `vendor_ledger.db-wal` are flushed into `vendor_ledger.db` before scale-to-zero.

### Pattern B: Ephemeral Local NVMe + Object-Store Bucket Sync (Litestream / Periodic Snapshot)
When POSIX NFS/EFS is unavailable or higher IOPS is required:
1. Run `vendor_ledger.db` on container-local ephemeral volume (`/app/data`) with continuous WAL replication (e.g., Litestream sidecar streaming WAL segments to S3 / Azure Blob / GCS).
2. On container startup (entrypoint wrapper before `uvicorn`), restore the latest verified snapshot + WAL segments from object storage if `/app/data/vendor_ledger.db` is absent.
3. On `SIGTERM`, flush `PRAGMA wal_checkpoint(TRUNCATE)` and push the final WAL generation + daily SHA-256 chain-head anchor to object storage.

> **Invariant:** Regardless of Pattern A or Pattern B, `AuditLedgerStore.verify_decision_ledger_chain()` verifies hash-chain continuity at startup and fails closed (`LEDGER_INTEGRITY_VIOLATION`) if any row is tampered or truncated.

## 3. Audit Log Rotation & Retention Quotas

| Setting | Default | Purpose |
| :--- | :--- | :--- |
| `DECISION_LEDGER_RETENTION_DAYS` | `2555` | 7-year compliance retention for `decision_ledger` entries |
| `AUDIT_LOG_MAX_FILE_MB` | `50` | Rotates `audit-YYYY-MM-DD.jsonl` before exceeding 50MB |
| `AUDIT_LOG_MAX_RETENTION_DAYS` | `30` | Prunes rotated JSONL files older than 30 days |
| `AUDIT_LOG_MAX_SIZE_MB` | `500` | Enforces 500MB cumulative cap on `audit_logs/` |
| `WAL_CHECKPOINT_MAX_MB` | `50` | Triggers `PASSIVE`/`TRUNCATE` WAL checkpointing when WAL grows beyond 50MB |
