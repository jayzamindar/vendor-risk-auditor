# MCP Runbooks & HITL Resume Module (`prompts/modules/MCP_Runbooks.md`)

- Expose `vendor://` resources (`vendor://audit/ledger`, `vendor://policies/risk-matrix`, `vendor://config/tprm-catalog`, `vendor://runbooks/vendor-audit`).
- Tier 3+ (`Risk 3-4`) approvals pause via SQLite WAL checkpoint and resume only via authenticated `POST /v1/plans/{plan_id}/resume` with `reviewer` role (`reviewer_id != requester_id`).
