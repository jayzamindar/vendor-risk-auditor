"""Standard I/O JSON-RPC 2.0 MCP server with raw-byte UTF-8 buffering and 10MB cap."""

from __future__ import annotations

import json
import logging
import sys
from typing import Any, BinaryIO

from vendor_risk_auditor.config import Settings
from vendor_risk_auditor.ledger.store import AuditLedgerStore
from vendor_risk_auditor.mcp.protocol import (
    PROTOCOL_VERSION,
    dispatch_jsonrpc,
    dispatch_jsonrpc_batch,
    jsonrpc_error,
)

MAX_PAYLOAD_SIZE_BYTES = 10_485_760
_READ_CHUNK_BYTES = 4096

_logger = logging.getLogger("vendor_risk_auditor.mcp.stdio")
if not _logger.handlers:
    _stderr_handler = logging.StreamHandler(sys.stderr)
    _stderr_handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    _logger.addHandler(_stderr_handler)
    _logger.propagate = False


def read_raw_jsonrpc_frame(stream: BinaryIO, max_bytes: int) -> tuple[bytes | None, bool]:
    """Read raw bytes up to newline boundary without splitting multibyte UTF-8.

    Returns (raw_line, oversized). Returns (None, False) on clean EOF.
    """
    raw = stream.readline(max_bytes + 1)
    if not raw:
        return None, False
    if len(raw) > max_bytes:
        while not raw.endswith(b"\n"):
            more = stream.readline(max_bytes + 1)
            if not more:
                break
            raw = more
        return b"", True
    return raw, False


def handle_jsonrpc_line(
    raw_line: bytes,
    settings: Settings | None = None,
    store: AuditLedgerStore | None = None,
) -> dict[str, Any] | list[dict[str, Any]]:
    """Process a single raw-byte JSON-RPC 2.0 frame enforcing 10MB ceiling."""
    cfg = settings or Settings()
    if len(raw_line) > cfg.max_payload_size_bytes:
        return jsonrpc_error(None, -32600, "Payload exceeds 10MB ceiling.")

    try:
        decoded = raw_line.decode("utf-8").strip()
        payload = json.loads(decoded)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return jsonrpc_error(None, -32700, f"Parse error: {exc}")

    effective_store = store or AuditLedgerStore(
        db_path=cfg.db_path,
        audit_log_dir=cfg.audit_log_dir,
        filelock_timeout_sec=cfg.filelock_timeout_sec,
        signing_secret=cfg.plan_signing_secret,
        previous_signing_secret=cfg.plan_signing_secret_previous,
    )

    if isinstance(payload, list):
        return dispatch_jsonrpc_batch(
            payload,
            settings=cfg,
            store=effective_store,
            max_batch_size=cfg.max_jsonrpc_batch_size,
        )

    if not isinstance(payload, dict):
        return jsonrpc_error(None, -32600, "Invalid JSON-RPC request object.")

    return dispatch_jsonrpc(payload, settings=cfg, store=effective_store)


def run_stdio_loop(
    settings: Settings | None = None,
    store: AuditLedgerStore | None = None,
    stdin_stream: BinaryIO | None = None,
    stdout_stream: Any = None,
) -> None:
    """Run line-delimited JSON-RPC 2.0 loop over stdin/stdout with stderr logging."""
    cfg = settings or Settings()
    in_stream: BinaryIO = stdin_stream if stdin_stream is not None else sys.stdin.buffer
    out_stream = stdout_stream if stdout_stream is not None else sys.stdout
    effective_store = store or AuditLedgerStore(
        db_path=cfg.db_path,
        audit_log_dir=cfg.audit_log_dir,
        filelock_timeout_sec=cfg.filelock_timeout_sec,
        signing_secret=cfg.plan_signing_secret,
        previous_signing_secret=cfg.plan_signing_secret_previous,
    )

    try:
        while True:
            raw_line, oversized = read_raw_jsonrpc_frame(in_stream, cfg.max_payload_size_bytes)
            if raw_line is None:
                break
            if oversized:
                response: dict[str, Any] | list[dict[str, Any]] = jsonrpc_error(
                    None, -32600, "Payload exceeds 10MB ceiling."
                )
            else:
                if not raw_line.strip():
                    continue
                response = handle_jsonrpc_line(raw_line, settings=cfg, store=effective_store)
            out_stream.write(json.dumps(response, ensure_ascii=False) + "\n")
            out_stream.flush()
    except (BrokenPipeError, EOFError):
        return
    except Exception as exc:
        _logger.error("stdio transport error: %s", exc)


__all__ = [
    "MAX_PAYLOAD_SIZE_BYTES",
    "PROTOCOL_VERSION",
    "handle_jsonrpc_line",
    "read_raw_jsonrpc_frame",
    "run_stdio_loop",
]
