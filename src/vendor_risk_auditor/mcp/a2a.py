"""Optional Agent2Agent (A2A) interoperability endpoints with SSRF and cycle guards."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import socket
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse, urlunparse

import httpx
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
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    if mapped is not None:
        ip_obj = mapped
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _is_obfuscated_ip_hostname(hostname: str) -> bool:
    """Detect decimal, hex, or octal IPv4 obfuscation (e.g. 2130706433, 0x7f000001)."""
    if hostname.isdigit() or hostname.startswith("0x"):
        return True
    labels = hostname.split(".")
    if labels and all(lbl.startswith("0x") or lbl.isdigit() for lbl in labels):
        return any(lbl.startswith("0x") or (len(lbl) > 1 and lbl.startswith("0")) for lbl in labels)
    return False


def resolve_and_pin_a2a_url(
    url: str,
    *,
    is_production: bool = False,
    fail_on_dns_error: bool = False,
) -> tuple[bool, str | None, str | None]:
    """Validate outbound A2A URL and return a pinned public IP to prevent DNS rebinding."""
    parsed = urlparse(url.strip())
    allowed_schemes = {"https"} if is_production else {"https", "http"}
    if parsed.scheme.lower() not in allowed_schemes:
        return False, None, f"Disallowed URL scheme '{parsed.scheme}'."

    if parsed.username is not None or parsed.password is not None:
        return False, None, "Disallowed userinfo in outbound target_url."

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        return False, None, "Missing hostname in target_url."

    if _is_obfuscated_ip_hostname(hostname):
        return False, None, f"Blocked obfuscated numeric IP hostname '{hostname}'."

    if (
        hostname in _BLOCKED_HOSTNAMES
        or hostname.endswith(".local")
        or hostname.endswith(".internal")
    ):
        return False, None, f"Blocked internal hostname '{hostname}'."

    try:
        if _is_blocked_ip(hostname):
            return False, None, f"Blocked non-public IP address '{hostname}'."
        return True, hostname, None
    except ValueError:
        pass

    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        addr_infos = socket.getaddrinfo(hostname, port)
    except OSError as exc:
        if fail_on_dns_error:
            return False, None, f"DNS resolution failed for '{hostname}': {exc}"
        # Allow syntactically valid public domain names when offline/DNS-isolated,
        # while still blocking explicit private/loopback/link-local targets.
        return True, None, None

    pinned_ip: str | None = None
    for info in addr_infos:
        resolved_ip = str(info[4][0]).split("%", 1)[0]
        try:
            if _is_blocked_ip(resolved_ip):
                return False, None, f"Hostname '{hostname}' resolved to blocked IP '{resolved_ip}'."
            if pinned_ip is None:
                pinned_ip = resolved_ip
        except ValueError:
            continue
    if pinned_ip is None and fail_on_dns_error:
        return False, None, f"No valid public IP resolved for '{hostname}'."
    return True, pinned_ip, None


def validate_outbound_a2a_url(url: str, *, is_production: bool = False) -> tuple[bool, str | None]:
    """Validate outbound A2A target URL against SSRF vectors."""
    ok, _pinned_ip, err = resolve_and_pin_a2a_url(url, is_production=is_production)
    return ok, err


def dispatch_a2a_callback(
    target_url: str,
    payload: dict[str, Any],
    *,
    is_production: bool = False,
    timeout_sec: float = 5.0,
    http_client: httpx.Client | None = None,
) -> httpx.Response:
    """Dispatch an outbound A2A HTTP callback pinned to the validated public IP."""
    ok, pinned_ip, err = resolve_and_pin_a2a_url(
        target_url,
        is_production=is_production,
        fail_on_dns_error=True,
    )
    if not ok or not pinned_ip:
        raise ValueError(f"SSRF_BLOCKED: {err or 'Unable to pin public IP.'}")

    parsed = urlparse(target_url.strip())
    orig_hostname = parsed.hostname or ""
    ip_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    netloc = f"{ip_host}:{parsed.port}" if parsed.port else ip_host
    pinned_url = urlunparse(parsed._replace(netloc=netloc))
    host_header = f"{orig_hostname}:{parsed.port}" if parsed.port else orig_hostname
    headers = {"Host": host_header}
    extensions = {"sni_hostname": orig_hostname} if parsed.scheme.lower() == "https" else {}

    if http_client is not None:
        return http_client.post(
            pinned_url,
            json=payload,
            headers=headers,
            extensions=extensions,
            timeout=timeout_sec,
            follow_redirects=False,
        )
    with httpx.Client(timeout=timeout_sec, follow_redirects=False) as client:
        return client.post(pinned_url, json=payload, headers=headers, extensions=extensions)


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
    previous_signing_secret: str = "",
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
    candidate_secrets = [signing_secret]
    if previous_signing_secret and previous_signing_secret != signing_secret:
        candidate_secrets.append(previous_signing_secret)
    if not any(
        hmac.compare_digest(task.signature, sign_a2a_task(signable, secret))
        for secret in candidate_secrets
    ):
        return False, 401, "INVALID_SIGNATURE"

    return True, 200, None
