"""Vendor Risk Auditor package root with backward-compatibility shims."""

from vendor_risk_auditor.cli import main
from vendor_risk_auditor.config import Config, Settings, get_settings
from vendor_risk_auditor.guardrails import GuardrailEngine
from vendor_risk_auditor.heuristics import CatalogNotFoundError, HeuristicEngine
from vendor_risk_auditor.ledger import AuditLedgerStore
from vendor_risk_auditor.mcp import create_app, handle_jsonrpc_line
from vendor_risk_auditor.models import (
    ActionType,
    AuditPlan,
    DecisionLedgerEntry,
    HITLCheckpoint,
    PrincipalRecord,
    RemediationAction,
    RollbackSnapshot,
    VendorSecurityPacket,
)
from vendor_risk_auditor.reasoner import GeminiReasonerClient, OpenRouterFallbackClient

__version__ = "0.1.0"

__all__ = [
    "ActionType",
    "AuditLedgerStore",
    "AuditPlan",
    "CatalogNotFoundError",
    "Config",
    "DecisionLedgerEntry",
    "GeminiReasonerClient",
    "GuardrailEngine",
    "HITLCheckpoint",
    "HeuristicEngine",
    "OpenRouterFallbackClient",
    "PrincipalRecord",
    "RemediationAction",
    "RollbackSnapshot",
    "Settings",
    "VendorSecurityPacket",
    "__version__",
    "create_app",
    "get_settings",
    "handle_jsonrpc_line",
    "main",
]
