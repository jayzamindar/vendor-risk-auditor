"""Standard I/O JSON-RPC 2.0 MCP server with 10MB raw-byte frame ceiling."""

from __future__ import annotations

import json
import sys
from typing import Any

from vendor_risk_auditor.config import Settings
from vendor_risk_auditor.heuristics.engine import HeuristicEngine
from vendor_risk_auditor.models.telemetry import VendorSecurityPacket

MAX_PAYLOAD_SIZE_BYTES = 10_485_760
PROTOCOL_VERSION = "2024-11-05"


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def handle_jsonrpc_line(raw_line: bytes, settings: Settings | None = None) -> dict[str, Any]:
    """Process a single raw-byte JSON-RPC 2.0 frame enforcing 10MB ceiling."""
    cfg = settings or Settings()
    if len(raw_line) > cfg.max_payload_size_bytes:
        return _jsonrpc_error(None, -32600, "Payload exceeds 10MB ceiling.")

    try:
        decoded = raw_line.decode("utf-8").strip()
        payload = json.loads(decoded)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return _jsonrpc_error(None, -32700, f"Parse error: {exc}")

    if not isinstance(payload, dict):
        return _jsonrpc_error(None, -32600, "Invalid JSON-RPC request object.")

    req_id = payload.get("id")
    method = payload.get("method")
    params = payload.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}, "prompts": {}, "resources": {}},
                "serverInfo": {"name": "vendor-risk-auditor", "version": "0.1.0"},
            },
        }

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": [
                    {"name": "audit_vendor_packet", "description": "Audit vendor telemetry"},
                    {"name": "get_tprm_audit_summary", "description": "Get TPRM summary"},
                ]
            },
        }

    if method == "tools/call":
        tool_name = params.get("name")
        arguments = params.get("arguments") or {}
        if tool_name == "audit_vendor_packet":
            packet = VendorSecurityPacket.model_validate(arguments)
            engine = HeuristicEngine(signing_secret=cfg.plan_signing_secret)
            plan = engine.evaluate(packet, dry_run=bool(arguments.get("dry_run", False)))
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": plan.model_dump_json()}]},
            }
        return _jsonrpc_error(req_id, -32601, f"Unknown tool: {tool_name}")

    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def run_stdio_loop(settings: Settings | None = None) -> None:
    """Run line-delimited JSON-RPC 2.0 loop over stdin/stdout with stderr logging."""
    cfg = settings or Settings()
    try:
        while True:
            raw_line = sys.stdin.buffer.readline(cfg.max_payload_size_bytes + 1)
            if not raw_line:
                break
            response = handle_jsonrpc_line(raw_line, settings=cfg)
            sys.stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    except (BrokenPipeError, EOFError):
        return
    except Exception as exc:
        sys.stderr.write(f"stdio transport error: {exc}\n")
        sys.stderr.flush()
