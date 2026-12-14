"""Isolated pypdf child-process worker for decompression-bomb & DoS defense (ADV-006)."""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import io
import multiprocessing
import os
import re
import signal
import threading
import unicodedata
from contextlib import suppress
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

_FORBIDDEN_PDF_TOKENS = (
    b"/JavaScript",
    b"/JS",
    b"/Launch",
    b"/EmbeddedFiles",
    b"/XFA",
)
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_DEFAULT_WORKER_SEMAPHORE = threading.Semaphore(2)
_ASYNC_SEMAPHORE_LOCK = threading.Lock()
_ASYNC_WORKER_SEMAPHORES: dict[int, threading.Semaphore] = {}


def _get_shared_worker_semaphore(max_concurrent_workers: int) -> threading.Semaphore:
    bounded = max(1, max_concurrent_workers)
    with _ASYNC_SEMAPHORE_LOCK:
        sem = _ASYNC_WORKER_SEMAPHORES.get(bounded)
        if sem is None:
            sem = threading.Semaphore(bounded)
            _ASYNC_WORKER_SEMAPHORES[bounded] = sem
        return sem


class PdfPageChunk(BaseModel):
    """Sanitized, NFKC-normalized page chunk extracted from a PDF."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    page_number: int = Field(ge=1)
    canonical_text: str
    chunk_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")


class PdfExtractionResult(BaseModel):
    """Fail-closed result from isolated pypdf extraction."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    quarantined: bool
    quarantine_reason: str | None = None
    pages: tuple[PdfPageChunk, ...] = ()
    total_pages: int = Field(default=0, ge=0)
    total_chars: int = Field(default=0, ge=0)
    error: str | None = None


def _sanitize_page_text(raw_text: str) -> str:
    stripped = _CONTROL_CHAR_RE.sub("", raw_text)
    return unicodedata.normalize("NFKC", stripped).strip()


def _has_forbidden_active_content(pdf_bytes: bytes, reader: Any) -> str | None:
    """Detect /JavaScript, /JS, /Launch, /EmbeddedFiles, or /XFA in bytes or catalog."""
    for token in _FORBIDDEN_PDF_TOKENS:
        if token in pdf_bytes:
            return f"Forbidden PDF active-content token detected: {token.decode('ascii')}"

    try:
        root = reader.trailer.get("/Root", {})
        if hasattr(root, "get_object"):
            root = root.get_object()
        if isinstance(root, dict):
            root_str = repr(root)
            for token in _FORBIDDEN_PDF_TOKENS:
                key = token.decode("ascii")
                if key in root_str:
                    return f"Forbidden PDF catalog key detected: {key}"
    except Exception:
        return "Malformed PDF trailer/catalog structure."
    return None


def _configure_posix_memory_limit(max_memory_mb: int) -> None:
    """Configure POSIX RLIMIT_DATA heap cap without blocking 64-bit shared-library mmap."""
    try:
        import resource  # noqa: PLC0415
    except ImportError:
        return

    rlimit_data = getattr(resource, "RLIMIT_DATA", None)
    setrlimit_fn = getattr(resource, "setrlimit", None)
    if rlimit_data is None or not callable(setrlimit_fn):
        return

    limit_bytes = max_memory_mb * 1024 * 1024
    getrlimit_fn = getattr(resource, "getrlimit", None)
    rlim_infinity = getattr(resource, "RLIM_INFINITY", -1)
    if callable(getrlimit_fn):
        _soft, hard = getrlimit_fn(rlimit_data)
        if hard != rlim_infinity and limit_bytes > hard:
            limit_bytes = int(hard)
    setrlimit_fn(rlimit_data, (limit_bytes, limit_bytes))


def _get_process_rss_bytes() -> int | None:
    """Return current process physical RSS in bytes via psutil or /proc/self/statm."""
    try:
        psutil_mod = importlib.import_module("psutil")
        return int(psutil_mod.Process().memory_info().rss)
    except Exception:
        pass

    statm_path = Path("/proc/self/statm")
    if statm_path.exists():
        try:
            parts = statm_path.read_text(encoding="utf-8").split()
            sysconf_fn = getattr(os, "sysconf", None)
            if len(parts) >= 2 and callable(sysconf_fn):
                page_size = int(sysconf_fn("SC_PAGE_SIZE"))
                return int(parts[1]) * page_size
        except (OSError, ValueError, TypeError, AttributeError):
            return None
    return None


def _enforce_rss_ceiling(max_memory_mb: int) -> None:
    """Raise MemoryError if physical RSS exceeds max_memory_mb."""
    rss_bytes = _get_process_rss_bytes()
    if rss_bytes is None:
        return
    limit_bytes = max_memory_mb * 1024 * 1024
    if rss_bytes > limit_bytes:
        rss_mb = rss_bytes / (1024 * 1024)
        raise MemoryError(
            f"PDF worker physical RSS {rss_mb:.1f}MB exceeds {max_memory_mb}MB ceiling."
        )


def _pdf_worker_entrypoint(
    pdf_bytes: bytes,
    max_pages: int,
    max_chars: int,
    max_memory_mb: int,
    result_queue: Any,
) -> None:
    """Child-process entrypoint executed via multiprocessing 'spawn'."""
    try:
        if os.name == "posix":
            setsid_fn = getattr(os, "setsid", None)
            if callable(setsid_fn):
                with suppress(OSError):
                    setsid_fn()
        _configure_posix_memory_limit(max_memory_mb)
        _enforce_rss_ceiling(max_memory_mb)

        from pypdf import PdfReader  # noqa: PLC0415

        reader = PdfReader(io.BytesIO(pdf_bytes), strict=False)
        _enforce_rss_ceiling(max_memory_mb)
        if reader.is_encrypted:
            result_queue.put(
                {
                    "quarantined": True,
                    "quarantine_reason": "HOSTILE_OR_MALFORMED_DOCUMENT",
                    "error": "Encrypted or password-protected PDF rejected.",
                }
            )
            return

        forbidden_reason = _has_forbidden_active_content(pdf_bytes, reader)
        if forbidden_reason is not None:
            result_queue.put(
                {
                    "quarantined": True,
                    "quarantine_reason": "HOSTILE_OR_MALFORMED_DOCUMENT",
                    "error": forbidden_reason,
                }
            )
            return

        num_pages = len(reader.pages)
        if num_pages > max_pages:
            result_queue.put(
                {
                    "quarantined": True,
                    "quarantine_reason": "HOSTILE_OR_MALFORMED_DOCUMENT",
                    "error": f"PDF page count {num_pages} exceeds ceiling {max_pages}.",
                }
            )
            return

        pages_out: list[dict[str, Any]] = []
        total_chars = 0

        for idx, page in enumerate(reader.pages, start=1):
            # Strip annotations before text extraction to prevent hidden annotation injection.
            if "/Annots" in page:
                del page["/Annots"]
            extracted = page.extract_text() or ""
            _enforce_rss_ceiling(max_memory_mb)
            canonical = _sanitize_page_text(extracted)
            total_chars += len(canonical)
            if total_chars > max_chars:
                result_queue.put(
                    {
                        "quarantined": True,
                        "quarantine_reason": "HOSTILE_OR_MALFORMED_DOCUMENT",
                        "error": (
                            f"Extracted character count {total_chars} exceeds ceiling {max_chars}."
                        ),
                    }
                )
                return

            chunk_sha256 = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            pages_out.append(
                {
                    "page_number": idx,
                    "canonical_text": canonical,
                    "chunk_sha256": chunk_sha256,
                }
            )

        result_queue.put(
            {
                "quarantined": False,
                "quarantine_reason": None,
                "pages": pages_out,
                "total_pages": num_pages,
                "total_chars": total_chars,
                "error": None,
            }
        )
    except Exception as exc:
        result_queue.put(
            {
                "quarantined": True,
                "quarantine_reason": "HOSTILE_OR_MALFORMED_DOCUMENT",
                "error": f"PDF extraction failed: {type(exc).__name__}: {exc}",
            }
        )


def extract_pdf_isolated(
    pdf_bytes: bytes,
    *,
    max_memory_mb: int = 512,
    timeout_sec: float = 30.0,
    max_pages: int = 500,
    max_chars: int = 2_000_000,
    worker_semaphore: threading.Semaphore | None = None,
) -> PdfExtractionResult:
    """Extract and sanitize PDF text inside an isolated 'spawn' child process."""
    if not pdf_bytes:
        return PdfExtractionResult(
            quarantined=True,
            quarantine_reason="HOSTILE_OR_MALFORMED_DOCUMENT",
            error="Empty PDF payload.",
        )

    sem = worker_semaphore or _DEFAULT_WORKER_SEMAPHORE
    ctx = multiprocessing.get_context("spawn")
    with sem:
        result_queue = ctx.Queue(maxsize=1)
        proc = ctx.Process(
            target=_pdf_worker_entrypoint,
            args=(pdf_bytes, max_pages, max_chars, max_memory_mb, result_queue),
            daemon=True,
        )
        proc.start()
        proc.join(timeout=timeout_sec)

        if proc.is_alive():
            pid = getattr(proc, "pid", None)
            if os.name == "posix" and pid is not None:
                killpg_fn = getattr(os, "killpg", None)
                if callable(killpg_fn):
                    with suppress(ProcessLookupError, PermissionError, OSError):
                        killpg_fn(pid, signal.SIGTERM)
            proc.terminate()
            proc.join(timeout=2.0)
            if proc.is_alive():
                if os.name == "posix" and pid is not None:
                    killpg_fn = getattr(os, "killpg", None)
                    sigkill = getattr(signal, "SIGKILL", signal.SIGTERM)
                    if callable(killpg_fn):
                        with suppress(ProcessLookupError, PermissionError, OSError):
                            killpg_fn(pid, sigkill)
                proc.kill()
                proc.join(timeout=1.0)
            return PdfExtractionResult(
                quarantined=True,
                quarantine_reason="HOSTILE_OR_MALFORMED_DOCUMENT",
                error=f"PDF worker exceeded {timeout_sec}s timeout and was terminated.",
            )

        if proc.exitcode != 0 or result_queue.empty():
            return PdfExtractionResult(
                quarantined=True,
                quarantine_reason="HOSTILE_OR_MALFORMED_DOCUMENT",
                error=f"PDF worker exited abnormally (exitcode={proc.exitcode}).",
            )

        payload = result_queue.get_nowait()
        if payload.get("quarantined", True):
            return PdfExtractionResult(
                quarantined=True,
                quarantine_reason=payload.get("quarantine_reason", "HOSTILE_OR_MALFORMED_DOCUMENT"),
                error=payload.get("error", "Hostile or malformed PDF."),
            )

        pages = tuple(PdfPageChunk(**p) for p in payload.get("pages", ()))
        return PdfExtractionResult(
            quarantined=False,
            quarantine_reason=None,
            pages=pages,
            total_pages=int(payload.get("total_pages", len(pages))),
            total_chars=int(payload.get("total_chars", 0)),
            error=None,
        )


async def extract_pdf_isolated_async(
    pdf_bytes: bytes,
    *,
    max_memory_mb: int = 512,
    timeout_sec: float = 30.0,
    max_pages: int = 500,
    max_chars: int = 2_000_000,
    max_concurrent_workers: int = 2,
) -> PdfExtractionResult:
    """Async wrapper offloading isolated PDF worker execution to a worker thread."""
    sem = _get_shared_worker_semaphore(max_concurrent_workers)
    return await asyncio.to_thread(
        extract_pdf_isolated,
        pdf_bytes,
        max_memory_mb=max_memory_mb,
        timeout_sec=timeout_sec,
        max_pages=max_pages,
        max_chars=max_chars,
        worker_semaphore=sem,
    )
