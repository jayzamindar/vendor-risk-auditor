"""Optional Agent2Agent (A2A) interoperability endpoints with SSRF and cycle guards."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import socket
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field

MAX_A2A_DELEGATION_DEPTH = 3
MAX_A2A_TTL_SECONDS = 300
AGENT_ID = "vendor-risk-auditor"

_BLOCKED_HOSTNAMES = frozenset({"localhost", "metadata.google.internal"})


class A2ATaskRequest(BaseModel):
    """Signed peer-agent delegation request for POST /v1/a2a/tasks."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    task_id: str = Field(min_length=4, max_length=128)
    source_agent: str = Field(min_length=2, max_length=128)
    target_url: str = Field(min_length=8, max_length=2048)
    payload: dict[str, Any]
    issued_at: datetime
    expires_at: datetime
    signature: str = Field(min_length=64, max_length=64)
    delegation_depth: int = Field(default=0, ge=0)
    visited_agents: tuple[str, ...] = ()


def build_agent_card() -> dict[str, Any]:
    """Return read-only /.well-known/agent.json AgentCard manifest."""
    return {
        "name": AGENT_ID,
        "version": "0.1.0",
        "description": "Enterprise Vendor Risk & TPRM Auditor with deterministic guardrails.",
        "protocols": {"mcp": "2024-11-05", "a2a": "1.0"},
        "endpoints": {
            "mcp_sse": "/v1/sse",
            "mcp_messages": "/v1/messages",
            "a2a_tasks": "/v1/a2a/tasks",
            "hitl_resume": "/v1/plans/{plan_id}/resume",
        },
        "capabilities": {
            "tools": [
                "audit_vendor_packet",
                "generate_remediation_plan",
                "get_tprm_audit_summary",
            ],
            "max_delegation_depth": MAX_A2A_DELEGATION_DEPTH,
        },
    }


def _is_blocked_ip(ip_str: str) -> bool:
    ip_obj = ipaddress.ip_address(ip_str)
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_outbound_a2a_url(url: str, *, is_production: bool = False) -> tuple[bool, str | None]:
    """Validate outbound A2A target URL against SSRF vectors."""
    parsed = urlparse(url.strip())
    allowed_schemes = {"https"} if is_production else {"https", "http"}
    if parsed.scheme.lower() not in allowed_schemes:
        return False, f"Disallowed URL scheme '{parsed.scheme}'."

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        return False, "Missing hostname in target_url."

    if (
        hostname in _BLOCKED_HOSTNAMES
        or hostname.endswith(".local")
        or hostname.endswith(".internal")
    ):
        return False, f"Blocked internal hostname '{hostname}'."

    try:
        if _is_blocked_ip(hostname):
            return False, f"Blocked non-public IP address '{hostname}'."
        return True, None
    except ValueError:
        pass

    try:
        addr_infos = socket.getaddrinfo(hostname, None)
    except OSError:
        # Allow syntactically valid public domain names when offline/DNS-isolated,
        # while still blocking explicit private/loopback/link-local targets.
        return True, None

    for info in addr_infos:
        resolved_ip = str(info[4][0]).split("%", 1)[0]
        try:
            if _is_blocked_ip(resolved_ip):
                return False, f"Hostname '{hostname}' resolved to blocked IP '{resolved_ip}'."
        except ValueError:
            continue
    return True, None


def sign_a2a_task(task_body: dict[str, Any], signing_secret: str) -> str:
    """Compute canonical JSON HMAC-SHA256 signature for an A2ATaskRequest."""
    canonical = json.dumps(
        task_body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hmac.new(
        signing_secret.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_a2a_task(
    task: A2ATaskRequest,
    *,
    signing_secret: str,
    is_production: bool,
    now: datetime | None = None,
) -> tuple[bool, int, str | None]:
    """Verify A2A delegation depth, cycle detection, SSRF, TTL, and HMAC signature."""
    if task.delegation_depth >= MAX_A2A_DELEGATION_DEPTH:
        return False, 400, "DELEGATION_DEPTH_EXCEEDED"

    visited_norm = {agent.strip().casefold() for agent in task.visited_agents}
    if AGENT_ID in visited_norm or task.source_agent.strip().casefold() in visited_norm:
        return False, 409, "DELEGATION_CYCLE_DETECTED"

    url_ok, url_err = validate_outbound_a2a_url(task.target_url, is_production=is_production)
    if not url_ok:
        return False, 403, f"SSRF_BLOCKED: {url_err}"

    current_time = now if now is not None else datetime.now(UTC)
    issued = task.issued_at.replace(tzinfo=UTC) if task.issued_at.tzinfo is None else task.issued_at
    expires = (
        task.expires_at.replace(tzinfo=UTC) if task.expires_at.tzinfo is None else task.expires_at
    )
    ttl_sec = (expires - issued).total_seconds()
    if ttl_sec <= 0 or ttl_sec > MAX_A2A_TTL_SECONDS or current_time >= expires:
        return False, 401, "EXPIRED_OR_INVALID_TTL"

    signable = task.model_dump(mode="json", exclude={"signature"})
    expected_sig = sign_a2a_task(signable, signing_secret)
    if not hmac.compare_digest(task.signature, expected_sig):
        return False, 401, "INVALID_SIGNATURE"

    return True, 200, None
