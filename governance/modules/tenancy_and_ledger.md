# Tier-2 Module: Multi-Principal Tenancy & Append-Only Decision Ledger (`tenancy_and_ledger.md`)

> **Loaded on Demand For:** Phases `5.3`, `5.10`, `5.11`, `6.3`, `6.7`, `9.2`, and `9.10` (keeps `GEMINI.md < 380` and `Enterprise_Blueprint.md < 440` lines).

## 1. DB-Backed Multi-Principal Tenancy (`ADV-007`: `api_principals` & `X-Principal-Key`)
1. **Per-Principal Identity Table (`api_principals`):** Provision an `api_principals` SQLite WAL table via `PRAGMA user_version` migration with columns `(principal_id TEXT PRIMARY KEY, key_hash TEXT NOT NULL, tenant_id TEXT NOT NULL, role TEXT NOT NULL, is_active INTEGER NOT NULL DEFAULT 1, created_at_ms INTEGER NOT NULL)`.
2. **Constant-Time `X-Principal-Key` Authentication & Tenant Binding:**
   - Authenticate callers via `X-Principal-Key` (hashing the presented secret with SHA-256 and comparing against `key_hash` using `hmac.compare_digest()`).
   - Reject revoked (`is_active == 0`) or unknown keys fail-closed (`HTTP 401`), and bind `caller_principal` (`principal_id`) and `tenant_id` directly from the verified DB row—never trusting client-supplied `tenant_id`, `requester_id`, or `reviewer_id` headers/body fields on mismatch (`HTTP 403`).
   - Shared `MCP_API_KEY` may remain as an optional service/root fallback only when `ALLOW_SHARED_MCP_KEY_FALLBACK=true` (default `false` in multi-tenant production); when `REQUIRE_AUTH=true`, `{{PROJECT_ID}} check-env` verifies at least one active `api_principals` row or explicit bootstrap principal is configured.

## 2. Append-Only Hash-Chained Ledger & Key-Epoch Verification (`ADV-008` / `FOR-171-01`)
1. **Immutable `decision_ledger` Schema & SQLite Abort Triggers:**
   - Every `decision_ledger` row stores `(seq INTEGER PRIMARY KEY AUTOINCREMENT, plan_id TEXT NOT NULL, tenant_id TEXT NOT NULL, canonical_payload TEXT NOT NULL, prev_entry_hash TEXT NOT NULL, entry_hash TEXT NOT NULL, entry_hmac TEXT NOT NULL, hmac_key_id TEXT NOT NULL, created_at_ms INTEGER NOT NULL)`.
   - Enforce database-level immutability with SQLite triggers:
     - `CREATE TRIGGER trg_decision_ledger_no_update BEFORE UPDATE ON decision_ledger BEGIN SELECT RAISE(ABORT, 'decision_ledger is append-only'); END;`
     - `CREATE TRIGGER trg_decision_ledger_no_delete BEFORE DELETE ON decision_ledger BEGIN SELECT RAISE(ABORT, 'decision_ledger is append-only'); END;`
2. **Key-Epoch Separation (`entry_hash` vs. `entry_hmac`):**
   - Compute unkeyed `entry_hash = sha256(prev_entry_hash + ":" + canonical_payload)` so chain continuity across `seq = 1..N` remains 100% verifiable across arbitrary future `PLAN_SIGNING_SECRET` rotations.
   - Compute keyed `entry_hmac = hmac_sha256(PLAN_SIGNING_SECRET, entry_hash)` and store a non-secret 8-char `hmac_key_id = sha256(PLAN_SIGNING_SECRET)[:8]`.
   - `verify_ledger_chain()` always verifies `entry_hash` continuity across **all** rows (`1..N`), and verifies `entry_hmac` against active `[PLAN_SIGNING_SECRET, PLAN_SIGNING_SECRET_PREVIOUS]` for every row whose `hmac_key_id` matches an active/previous key—preventing false `LEDGER_INTEGRITY_VIOLATION` rollback loops after `PLAN_SIGNING_SECRET_PREVIOUS` is retired.
