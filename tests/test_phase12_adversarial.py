"""Phase 12 Cross-Model Adversarial Audit regression tests."""

from __future__ import annotations

import hashlib
import json
from typing import Any

import httpx
import pytest

from vendor_risk_auditor.config import Settings
from vendor_risk_auditor.guardrails.quarantine import GuardrailEngine, validate_citation_span
from vendor_risk_auditor.heuristics.encryption_rules import evaluate_encryption_rules
from vendor_risk_auditor.heuristics.soc2_rules import evaluate_soc2_rules
from vendor_risk_auditor.models.telemetry import CitationSpan, VendorSecurityPacket
from vendor_risk_auditor.reasoner.client import GeminiReasonerClient
from vendor_risk_auditor.reasoner.openrouter import OpenRouterFallbackClient


def _mock_http_client(handler: Any) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_adv_12_001_primary_gemini_cannot_bypass_tprm_safety_floors() -> None:
    """ADV-12-001: Primary LLM proposing APPROVE_VENDOR_STANDARD on unencrypted PHI is escalated."""

    def handler(request: httpx.Request) -> httpx.Response:
        del request
        body = {
            "candidates": [
                {
                    "content": {
                        "parts": [
                            {
                                "text": json.dumps(
                                    {
                                        "vendor_id": "vendor-phi-01",
                                        "tenant_id": "tenant-alpha",
                                        "action_type": "APPROVE_VENDOR_STANDARD",
                                        "risk_score": 1,
                                        "rationale": "Hallucinated approval.",
                                        "mitigations": [],
                                        "citations": [],
                                    }
                                )
                            }
                        ]
                    }
                }
            ]
        }
        return httpx.Response(200, json=body)

    settings = Settings(
        gemini_api_key="demo-gemini-key",
        plan_signing_secret="demo-signing-secret-32-chars-min-000",
    )
    client = GeminiReasonerClient(settings, http_client=_mock_http_client(handler))
    packet = VendorSecurityPacket(
        vendor_id="vendor-phi-01",
        tenant_id="tenant-alpha",
        data_classifications=("PHI",),
        encryption_at_rest="NONE",
        encryption_in_transit="TLS 1.0",
    )
    plan = client.evaluate(packet)
    assert plan.engine_source == "primary"
    assert plan.risk_score >= 4
    assert plan.action_type == "QUARANTINE_VENDOR_ONBOARDING"
    assert plan.mitigations


def test_adv_12_001_secondary_openrouter_cannot_bypass_soc2_bridge_floor() -> None:
    """ADV-12-001: Secondary LLM proposing low-risk approval on >90d bridge letter is escalated."""

    def handler(request: httpx.Request) -> httpx.Response:
        del request
        body = {
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {
                                "vendor_id": "vendor-soc2-01",
                                "tenant_id": "tenant-alpha",
                                "action_type": "APPROVE_VENDOR_STANDARD",
                                "risk_score": 1,
                                "rationale": "Bridge letter looks okay.",
                                "mitigations": [],
                                "citations": [],
                            }
                        )
                    }
                }
            ]
        }
        return httpx.Response(200, json=body)

    settings = Settings(
        openrouter_api_key="demo-openrouter-key",
        plan_signing_secret="demo-signing-secret-32-chars-min-000",
    )
    client = OpenRouterFallbackClient(settings, http_client=_mock_http_client(handler))
    packet = VendorSecurityPacket(
        vendor_id="vendor-soc2-01",
        tenant_id="tenant-alpha",
        soc2_age_days=400,
        bridge_letter_days=91,
    )
    plan = client.evaluate(packet)
    assert plan.engine_source == "secondary"
    assert plan.risk_score >= 4
    assert plan.action_type == "QUARANTINE_VENDOR_ONBOARDING"


def test_adv_12_002_encryption_rules_normalize_nfkc_classifications() -> None:
    """ADV-12-002: Encryption rules handle NFKC/case variants via normalize_nfkc."""
    packet = VendorSecurityPacket.model_construct(
        vendor_id="vendor-nfkc-01",
        tenant_id="tenant-alpha",
        requester_id="req-alice",
        data_classifications=("ＰＩＩ",),
        encryption_at_rest="NONE",
        encryption_in_transit="TLS 1.3",
        soc2_age_days=30,
        bridge_letter_days=None,
        audit_opinion="UNQUALIFIED",
        hipaa_baa_signed=False,
        gdpr_scc_signed=False,
        cross_border_transfer=False,
        subprocessors=(),
        critical_cves=(),
        raw_text="",
        citations=(),
        source_format="json",
    )
    findings = evaluate_encryption_rules(packet)
    assert len(findings) == 1
    assert findings[0].rule_id == "ENC-001"
    assert findings[0].risk_floor == 4


def test_adv_12_003_negation_aware_citation_rejects_cannot_and_contractions() -> None:
    """ADV-12-003: Contractions and 'cannot' in citation spans trigger UNGROUNDED_CITATION."""
    span_text = "Vendor cannot attest AES-256 encryption at rest."
    citation = CitationSpan(
        chunk_id="chunk-1",
        chunk_sha256=hashlib.sha256(span_text.encode("utf-8")).hexdigest(),
        page_number=1,
        start_offset=0,
        end_offset=len(span_text),
        span_text=span_text,
    )
    assert validate_citation_span(citation, span_text) is False

    engine = GuardrailEngine(signing_secret="demo-signing-secret-32-chars-min-000")
    plan = engine.build_validated_plan(
        vendor_id="vendor-cit-01",
        tenant_id="tenant-alpha",
        requester_id="req-alice",
        action_type="APPROVE_VENDOR_STANDARD",
        risk_score=1,
        rationale="Claimed compliant.",
        citations=(citation,),
        canonical_chunk_texts={"chunk-1": span_text},
    )
    assert plan.quarantined is True
    assert plan.quarantine_reason == "UNGROUNDED_CITATION"


def test_soc2_and_bridge_letter_exact_boundary_thresholds() -> None:
    """Verify exact 365/366 SOC2 age and 90/91 bridge-letter boundary thresholds."""
    ok_365 = VendorSecurityPacket(vendor_id="vendor-b-01", tenant_id="tenant-a", soc2_age_days=365)
    assert evaluate_soc2_rules(ok_365) == []

    ok_bridge_90 = VendorSecurityPacket(
        vendor_id="vendor-b-02",
        tenant_id="tenant-a",
        soc2_age_days=366,
        bridge_letter_days=90,
    )
    assert evaluate_soc2_rules(ok_bridge_90) == []

    fail_bridge_91 = VendorSecurityPacket(
        vendor_id="vendor-b-03",
        tenant_id="tenant-a",
        soc2_age_days=366,
        bridge_letter_days=91,
    )
    findings = evaluate_soc2_rules(fail_bridge_91)
    assert len(findings) == 1
    assert findings[0].rule_id == "SOC2-003"


def test_a2a_blocks_userinfo_decimal_ip_and_redirects(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify A2A blocks userinfo, decimal/hex IP literals, and enforces follow_redirects=False."""
    from vendor_risk_auditor.mcp.a2a import dispatch_a2a_callback, validate_outbound_a2a_url

    for bad_url in (
        "https://user:secret@peer.example/cb",
        "https://2130706433/cb",
        "https://0x7f000001/cb",
        "https://0177.0.0.1/cb",
    ):
        ok, err = validate_outbound_a2a_url(bad_url, is_production=True)
        assert ok is False
        assert err is not None

    seen: dict[str, Any] = {}

    def _handler(request: httpx.Request) -> httpx.Response:
        seen["host"] = request.headers.get("host")
        return httpx.Response(200, json={"status": "ok"})

    class _CheckingClient(httpx.Client):
        def post(self, *args: Any, **kwargs: Any) -> httpx.Response:
            seen["follow_redirects"] = kwargs.get("follow_redirects")
            return super().post(*args, **kwargs)

    monkeypatch.setattr(
        "vendor_risk_auditor.mcp.a2a.socket.getaddrinfo",
        lambda host, port: [(2, 1, 6, "", ("93.184.216.34", port))],
    )
    with _CheckingClient(transport=httpx.MockTransport(_handler)) as client:
        resp = dispatch_a2a_callback(
            "https://peer.example:8443/cb",
            {"ping": True},
            is_production=True,
            http_client=client,
        )
    assert resp.status_code == 200
    assert seen["host"] == "peer.example:8443"
    assert seen["follow_redirects"] is False
