"""Click CLI entrypoint for Vendor Risk Auditor."""

from __future__ import annotations

from pathlib import Path

import click
import uvicorn

from vendor_risk_auditor.config import Settings
from vendor_risk_auditor.heuristics.engine import HeuristicEngine
from vendor_risk_auditor.ledger.store import AuditLedgerStore
from vendor_risk_auditor.mcp.server_sse import create_app
from vendor_risk_auditor.mcp.server_stdio import run_stdio_loop
from vendor_risk_auditor.models.telemetry import VendorSecurityPacket


@click.group()
def main() -> None:
    """Vendor Risk Auditor CLI."""


@main.command("audit")
@click.argument("packet_path", type=click.Path(exists=True, path_type=Path))
@click.option("--dry-run", is_flag=True, default=False, help="Simulate without mutating state.")
def audit_command(packet_path: Path, dry_run: bool) -> None:
    """Audit a vendor security packet JSON file."""
    settings = Settings()
    raw = packet_path.read_text(encoding="utf-8")
    packet = VendorSecurityPacket.model_validate_json(raw)
    engine = HeuristicEngine(signing_secret=settings.plan_signing_secret)
    plan = engine.evaluate(packet, dry_run=dry_run)
    if not dry_run:
        store = AuditLedgerStore(
            db_path=settings.db_path,
            audit_log_dir=settings.audit_log_dir,
            filelock_timeout_sec=settings.filelock_timeout_sec,
            signing_secret=settings.plan_signing_secret,
        )
        store.record_plan(plan)
    click.echo(plan.model_dump_json(indent=2))


@main.command("serve")
@click.option(
    "--transport",
    type=click.Choice(["stdio", "sse"], case_sensitive=False),
    default="stdio",
)
def serve_command(transport: str) -> None:
    """Run MCP server over stdio or SSE."""
    settings = Settings()
    if transport.lower() == "stdio":
        run_stdio_loop(settings)
    else:
        app = create_app(settings)
        uvicorn.run(app, host="127.0.0.1", port=settings.port)
