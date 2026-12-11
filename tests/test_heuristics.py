"""Deterministic TPRM heuristic rule and catalog fallback tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vendor_risk_auditor.heuristics import (
    CatalogNotFoundError,
    HeuristicEngine,
    load_tprm_catalog,
)
from vendor_risk_auditor.models import SubprocessorRecord, VendorSecurityPacket


def test_clean_vendor_approved_standard() -> None:
    """Compliant vendor with AES-256, TLS 1.3, fresh SOC2, and clean opinion is approved."""
    packet = VendorSecurityPacket(
        vendor_id="vendor-clean-01",
        tenant_id="tenant-01",
        data_classifications=("PII",),
        encryption_at_rest="AES-256",
        encryption_in_transit="TLS 1.3",
        soc2_age_days=120,
        audit_opinion="UNQUALIFIED",
        gdpr_scc_signed=True,
    )
    plan = HeuristicEngine(signing_secret="sec").evaluate(packet)
    assert plan.action_type == "APPROVE_VENDOR_STANDARD"
    assert plan.risk_score == 1
    assert plan.quarantined is False


def test_pii_phi_encryption_floor_forces_quarantine() -> None:
    """Missing AES-256 or TLS 1.2+ for PII/PHI forces Risk >= 4 quarantine."""
    packet = VendorSecurityPacket(
        vendor_id="vendor-weak-enc",
        tenant_id="tenant-01",
        data_classifications=("PHI",),
        encryption_at_rest="AES-128",
        encryption_in_transit="TLS 1.3",
        hipaa_baa_signed=True,
    )
    plan = HeuristicEngine().evaluate(packet)
    assert plan.risk_score >= 4
    assert plan.action_type == "QUARANTINE_VENDOR_ONBOARDING"


def test_soc2_age_bridge_letter_and_opinion_floors() -> None:
    """Stale SOC2 (>365d), >90d bridge letter, or non-unqualified opinion force Risk >= 4."""
    stale_no_bridge = VendorSecurityPacket(
        vendor_id="vendor-stale-1",
        tenant_id="tenant-01",
        soc2_age_days=400,
        bridge_letter_days=None,
    )
    assert HeuristicEngine().evaluate(stale_no_bridge).risk_score >= 4

    stale_expired_bridge = VendorSecurityPacket(
        vendor_id="vendor-stale-2",
        tenant_id="tenant-01",
        soc2_age_days=400,
        bridge_letter_days=95,
    )
    assert HeuristicEngine().evaluate(stale_expired_bridge).risk_score >= 4

    stale_valid_bridge = VendorSecurityPacket(
        vendor_id="vendor-stale-3",
        tenant_id="tenant-01",
        soc2_age_days=400,
        bridge_letter_days=60,
    )
    assert HeuristicEngine().evaluate(stale_valid_bridge).action_type == "APPROVE_VENDOR_STANDARD"

    qualified_opinion = VendorSecurityPacket(
        vendor_id="vendor-qual-1",
        tenant_id="tenant-01",
        audit_opinion="QUALIFIED",
    )
    plan_qual = HeuristicEngine().evaluate(qualified_opinion)
    assert plan_qual.risk_score >= 4
    assert plan_qual.action_type == "QUARANTINE_VENDOR_ONBOARDING"


def test_legal_and_subprocessor_floors() -> None:
    """Missing BAA/SCCs require Risk >= 3; unapproved subprocessor forces Risk >= 4."""
    no_baa = VendorSecurityPacket(
        vendor_id="vendor-phi-1",
        tenant_id="tenant-01",
        data_classifications=("PHI",),
        hipaa_baa_signed=False,
    )
    plan_baa = HeuristicEngine().evaluate(no_baa)
    assert plan_baa.risk_score >= 3
    assert plan_baa.action_type == "APPROVE_WITH_DPA_ADDENDUM"

    no_scc = VendorSecurityPacket(
        vendor_id="vendor-pii-1",
        tenant_id="tenant-01",
        data_classifications=("PII",),
        cross_border_transfer=True,
        gdpr_scc_signed=False,
    )
    assert HeuristicEngine().evaluate(no_scc).risk_score >= 3

    bad_sub = VendorSecurityPacket(
        vendor_id="vendor-sub-1",
        tenant_id="tenant-01",
        subprocessors=(
            SubprocessorRecord(
                subprocessor_id="subproc-01",
                name="ShadowCloud",
                approved=False,
            ),
        ),
    )
    plan_sub = HeuristicEngine().evaluate(bad_sub)
    assert plan_sub.risk_score >= 4
    assert plan_sub.action_type == "QUARANTINE_VENDOR_ONBOARDING"


def test_cve_rules() -> None:
    """Single critical CVE restricts scope; multiple critical CVEs revoke access."""
    one_cve = VendorSecurityPacket(
        vendor_id="vendor-cve-1",
        tenant_id="tenant-01",
        critical_cves=("CVE-2026-0001",),
    )
    plan_one = HeuristicEngine().evaluate(one_cve)
    assert plan_one.risk_score >= 3
    assert plan_one.action_type == "RESTRICT_VENDOR_DATA_SCOPE"
    assert plan_one.execution_payload["rollback"] is not None

    two_cves = VendorSecurityPacket(
        vendor_id="vendor-cve-2",
        tenant_id="tenant-01",
        critical_cves=("CVE-2026-0001", "CVE-2026-0002"),
    )
    plan_two = HeuristicEngine().evaluate(two_cves)
    assert plan_two.risk_score >= 4
    assert plan_two.action_type == "REVOKE_VENDOR_ACCESS"
    assert plan_two.execution_payload["rollback"] is not None


def test_catalog_not_found_error(tmp_path: Path) -> None:
    """Missing or corrupted TPRM catalog must raise CatalogNotFoundError."""
    with pytest.raises(CatalogNotFoundError):
        load_tprm_catalog(tmp_path / "missing.json")

    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{not-valid-json", encoding="utf-8")
    with pytest.raises(CatalogNotFoundError):
        load_tprm_catalog(bad_file)

    good_file = tmp_path / "tprm_catalog.json"
    good_file.write_text(json.dumps({"version": "1.0.0"}), encoding="utf-8")
    assert load_tprm_catalog(good_file)["version"] == "1.0.0"
