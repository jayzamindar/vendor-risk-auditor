"""Thread-safe in-memory TPRM audit ledger metrics (Task 6.1)."""

from __future__ import annotations

import threading
from collections import defaultdict


class InMemoryAuditMetrics:
    """Thread-safe accumulation of TPRM audit counters."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._packets_processed: int = 0
        self._vendors_audited: set[tuple[str, str]] = set()
        self._quarantined_onboardings: int = 0
        self._high_risk_remediations: int = 0

        self._by_tenant_packets: dict[str, int] = defaultdict(int)
        self._by_tenant_vendors: dict[str, set[str]] = defaultdict(set)
        self._by_tenant_quarantined: dict[str, int] = defaultdict(int)
        self._by_tenant_high_risk: dict[str, int] = defaultdict(int)

    def record(
        self,
        *,
        tenant_id: str,
        vendor_id: str,
        risk_score: int,
        quarantined: bool,
    ) -> None:
        """Record a completed vendor audit packet in thread-safe memory."""
        with self._lock:
            self._packets_processed += 1
            self._vendors_audited.add((tenant_id, vendor_id))
            self._by_tenant_packets[tenant_id] += 1
            self._by_tenant_vendors[tenant_id].add(vendor_id)
            if quarantined:
                self._quarantined_onboardings += 1
                self._by_tenant_quarantined[tenant_id] += 1
            if risk_score >= 4:
                self._high_risk_remediations += 1
                self._by_tenant_high_risk[tenant_id] += 1

    def snapshot(self, tenant_id: str | None = None) -> dict[str, int]:
        """Return a consistent point-in-time snapshot of accumulated metrics."""
        with self._lock:
            if tenant_id is not None:
                return {
                    "packets_processed": self._by_tenant_packets.get(tenant_id, 0),
                    "vendors_audited": len(self._by_tenant_vendors.get(tenant_id, set())),
                    "quarantined_onboardings": self._by_tenant_quarantined.get(tenant_id, 0),
                    "high_risk_remediations": self._by_tenant_high_risk.get(tenant_id, 0),
                }
            return {
                "packets_processed": self._packets_processed,
                "vendors_audited": len(self._vendors_audited),
                "quarantined_onboardings": self._quarantined_onboardings,
                "high_risk_remediations": self._high_risk_remediations,
            }
