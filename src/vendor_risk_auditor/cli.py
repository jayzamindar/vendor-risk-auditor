"""Click CLI entrypoint for Vendor Risk Auditor."""

from __future__ import annotations

import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import click
import uvicorn

from vendor_risk_auditor.config import Settings, validate_secret_entropy
from vendor_risk_auditor.heuristics.engine import HeuristicEngine
from vendor_risk_auditor.ledger.store import _SCHEMA_VERSION, AuditLedgerStore
from vendor_risk_auditor.mcp.server_sse import create_app
from vendor_risk_auditor.mcp.server_stdio import run_stdio_loop
from vendor_risk_auditor.models.telemetry import VendorSecurityPacket


def run_env_preflight(settings: Settings) -> list[str]:
    """Validate runtime secrets, rotation window, principals, and DB schema version."""
    warnings: list[str] = []
    if settings.environment == "production":
        validate_secret_entropy("MCP_API_KEY", settings.mcp_api_key)
        validate_secret_entropy("PLAN_SIGNING_SECRET", settings.plan_signing_secret)
        validate_secret_entropy(
            "VENDOR_RISK_AUDITOR_WEBHOOK_SECRET",
            settings.vendor_risk_auditor_webhook_secret,
        )
        if settings.plan_signing_secret_previous:
            validate_secret_entropy(
                "PLAN_SIGNING_SECRET_PREVIOUS",
                settings.plan_signing_secret_previous,
            )
            if settings.plan_signing_secret_previous == settings.plan_signing_secret:
                raise RuntimeError(
                    "Fail-closed preflight error: PLAN_SIGNING_SECRET_PREVIOUS must differ "
                    "from PLAN_SIGNING_SECRET."
                )
            started_raw = (
                settings.plan_signing_rotation_started_at
                or os.environ.get("PLAN_SIGNING_SECRET_CREATED_AT", "")
            ).strip()
            if started_raw:
                try:
                    started_dt = datetime.fromisoformat(started_raw.replace("Z", "+00:00"))
                    if started_dt.tzinfo is None:
                        started_dt = started_dt.replace(tzinfo=UTC)
                except ValueError as exc:
                    raise RuntimeError(
                        "Fail-closed preflight error: invalid PLAN_SIGNING_ROTATION_STARTED_AT "
                        f"timestamp '{started_raw}'."
                    ) from exc
                age_hours = (datetime.now(UTC) - started_dt).total_seconds() / 3600.0
                if age_hours > float(settings.plan_signing_rotation_max_age_hours):
                    raise RuntimeError(
                        "Fail-closed preflight error: PLAN_SIGNING_SECRET_PREVIOUS rotation "
                        f"window exceeded ({age_hours:.1f}h > "
                        f"{settings.plan_signing_rotation_max_age_hours}h)."
                    )
            warnings.append(
                "PLAN_SIGNING_SECRET_PREVIOUS is active; retire within "
                f"{settings.plan_signing_rotation_max_age_hours}h."
            )

    if settings.db_path.exists():
        conn = sqlite3.connect(settings.db_path, timeout=5.0)
        try:
            row = conn.execute("PRAGMA user_version;").fetchone()
            user_version = int(row[0]) if row else 0
            if user_version > _SCHEMA_VERSION:
                raise RuntimeError(
                    f"Fail-closed preflight error: DB PRAGMA user_version={user_version} "
                    f"exceeds supported {_SCHEMA_VERSION}."
                )
            if user_version == 0:
                warnings.append("Database PRAGMA user_version=0 (migration required on boot).")
            if (
                settings.environment == "production"
                and settings.require_auth
                and not settings.allow_shared_mcp_key_fallback
            ):
                tbl = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='api_principals'"
                ).fetchone()
                if tbl is not None:
                    p_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(api_principals);")}
                    if "expires_at_ms" in p_cols:
                        now_ms = int(datetime.now(UTC).timestamp() * 1000)
                        cnt_row = conn.execute(
                            "SELECT COUNT(*) FROM api_principals "
                            "WHERE revoked_at_ms IS NULL "
                            "AND (expires_at_ms IS NULL OR expires_at_ms > ?)",
                            (now_ms,),
                        ).fetchone()
                    else:
                        cnt_row = conn.execute(
                            "SELECT COUNT(*) FROM api_principals WHERE revoked_at_ms IS NULL"
                        ).fetchone()
                    if int(cnt_row[0]) < 1:
                        warnings.append(
                            "No active api_principals rows found; ensure bootstrap principal "
                            "is provisioned."
                        )
        finally:
            conn.close()
    else:
        warnings.append(f"Database file {settings.db_path} will be initialized on boot.")
    return warnings


@click.group()
def main() -> None:
    """Vendor Risk Auditor CLI."""


@main.command("check-env")
def check_env_command() -> None:
    """Run zero-trust preflight checks for secrets, rotation, and DB compatibility."""
    try:
        settings = Settings()
        warnings = run_env_preflight(settings)
    except RuntimeError as exc:
        raise click.ClickException(str(exc)) from exc
    for warning in warnings:
        click.echo(f"WARNING: {warning}", err=True)
    click.echo(
        f"check-env passed (environment={settings.environment}, schema_max={_SCHEMA_VERSION})."
    )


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
