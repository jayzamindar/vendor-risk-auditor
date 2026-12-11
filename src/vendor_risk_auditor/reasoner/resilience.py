"""Resilience primitives: RAM watchdog, token/cost circuit breaker, and backoff."""

from __future__ import annotations

import ctypes
import logging
import random
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field

import httpx

logger = logging.getLogger(__name__)

DEFAULT_RAM_WATCHDOG_MB: float = 1750.0
TRANSIENT_HTTP_STATUS_CODES: frozenset[int] = frozenset({429, 503})


def get_process_rss_mb() -> float:
    """Return current process RSS memory in megabytes across Linux, macOS, and Windows."""
    if sys.platform == "win32":
        try:

            class _ProcessMemoryCounters(ctypes.Structure):
                _fields_ = [
                    ("cb", ctypes.c_ulong),
                    ("PageFaultCount", ctypes.c_ulong),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            from ctypes import wintypes

            counters = _ProcessMemoryCounters()
            counters.cb = ctypes.sizeof(_ProcessMemoryCounters)
            kernel32 = ctypes.windll.kernel32
            psapi = ctypes.windll.psapi
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            psapi.GetProcessMemoryInfo.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(_ProcessMemoryCounters),
                wintypes.DWORD,
            ]
            psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
            handle = kernel32.GetCurrentProcess()
            if psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                return float(counters.WorkingSetSize) / (1024.0 * 1024.0)
        except Exception:
            return 0.0
        return 0.0

    try:
        with open("/proc/self/statm", encoding="utf-8") as fh:
            parts = fh.read().split()
        if len(parts) >= 2:
            rss_pages = int(parts[1])
            page_size = 4096
            return (rss_pages * page_size) / (1024.0 * 1024.0)
    except OSError:
        pass

    try:
        import resource

        usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        # macOS reports bytes, Linux reports KiB
        divisor = (1024.0 * 1024.0) if sys.platform == "darwin" else 1024.0
        return float(usage) / divisor
    except Exception:
        return 0.0


class RamWatchdogError(RuntimeError):
    """Raised when process RSS approaches or breaches the 1750MB watchdog ceiling."""


class CircuitBreakerTrippedError(RuntimeError):
    """Raised when session token budget or daily API cost ceiling is breached."""


@dataclass
class CostCircuitBreaker:
    """Tracks cumulative session tokens and daily API cost to halt runaway loops."""

    max_session_tokens: int = 500_000
    daily_cost_limit_usd: float = 10.00
    session_tokens: int = 0
    daily_cost_usd: float = 0.0
    tripped: bool = False
    trip_reason: str | None = None
    _last_reset_day: str = field(default_factory=lambda: time.strftime("%Y-%m-%d", time.gmtime()))

    def _maybe_reset_daily(self) -> None:
        today = time.strftime("%Y-%m-%d", time.gmtime())
        if today != self._last_reset_day:
            self.daily_cost_usd = 0.0
            self._last_reset_day = today
            if self.trip_reason == "DAILY_COST_LIMIT_EXCEEDED":
                self.tripped = False
                self.trip_reason = None

    def check_or_raise(self) -> None:
        """Raise CircuitBreakerTrippedError if token or cost ceiling is exceeded."""
        self._maybe_reset_daily()
        if self.session_tokens >= self.max_session_tokens:
            self.tripped = True
            self.trip_reason = "SESSION_TOKEN_BUDGET_EXCEEDED"
            logger.warning("Circuit breaker tripped: %s", self.trip_reason)
            raise CircuitBreakerTrippedError(self.trip_reason)
        if self.daily_cost_usd >= self.daily_cost_limit_usd:
            self.tripped = True
            self.trip_reason = "DAILY_COST_LIMIT_EXCEEDED"
            logger.warning("Circuit breaker tripped: %s", self.trip_reason)
            raise CircuitBreakerTrippedError(self.trip_reason)

    def record_usage(
        self,
        *,
        prompt_tokens: int,
        completion_tokens: int,
        cost_usd: float,
    ) -> None:
        """Record token and cost consumption and trip breaker if limits are crossed."""
        self._maybe_reset_daily()
        self.session_tokens += max(0, prompt_tokens) + max(0, completion_tokens)
        self.daily_cost_usd += max(0.0, cost_usd)
        if self.session_tokens >= self.max_session_tokens:
            self.tripped = True
            self.trip_reason = "SESSION_TOKEN_BUDGET_EXCEEDED"
            logger.warning("Circuit breaker tripped after usage: %s", self.trip_reason)
        elif self.daily_cost_usd >= self.daily_cost_limit_usd:
            self.tripped = True
            self.trip_reason = "DAILY_COST_LIMIT_EXCEEDED"
            logger.warning("Circuit breaker tripped after usage: %s", self.trip_reason)


def check_ram_watchdog(
    *,
    ceiling_mb: float = DEFAULT_RAM_WATCHDOG_MB,
    memory_probe_mb: Callable[[], float] | None = None,
) -> float:
    """Check current RSS memory and raise RamWatchdogError if >= ceiling_mb."""
    probe = memory_probe_mb or get_process_rss_mb
    current_mb = probe()
    if current_mb >= ceiling_mb:
        logger.warning(
            "RAM watchdog triggered: %.2f MB >= %.2f MB ceiling",
            current_mb,
            ceiling_mb,
        )
        raise RamWatchdogError(f"Process RAM {current_mb:.1f}MB >= {ceiling_mb:.1f}MB watchdog.")
    return current_mb


def execute_with_backoff[T](
    fn: Callable[[], T],
    *,
    max_attempts: int = 3,
    base_delay_sec: float = 1.0,
    max_delay_sec: float = 8.0,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> T:
    """Execute `fn` with exponential backoff and full jitter on HTTP 429/503."""
    last_exc: Exception | None = None
    for attempt in range(max_attempts):
        try:
            return fn()
        except httpx.HTTPStatusError as exc:
            last_exc = exc
            status = exc.response.status_code if exc.response is not None else 0
            if status not in TRANSIENT_HTTP_STATUS_CODES or attempt >= max_attempts - 1:
                raise
            cap = min(max_delay_sec, base_delay_sec * (2**attempt))
            delay = random.uniform(0.0, cap)
            sleep_fn(delay)
    if last_exc is not None:  # pragma: no cover
        raise last_exc
    raise RuntimeError("execute_with_backoff exhausted without result")  # pragma: no cover
