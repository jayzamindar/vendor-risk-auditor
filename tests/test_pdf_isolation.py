"""Isolated pypdf child-process worker tests (ADV-006)."""

from __future__ import annotations

import io
import time
from typing import Any

import pytest
from pypdf import PdfWriter

from vendor_risk_auditor.ingestion import extract_pdf_isolated, extract_pdf_isolated_async


def _build_pdf_bytes(
    *,
    num_pages: int = 1,
    encrypt_password: str | None = None,
) -> bytes:
    """Create a valid minimal synthetic PDF using pypdf.PdfWriter."""
    writer = PdfWriter()
    for _ in range(num_pages):
        writer.add_blank_page(width=200, height=200)
    if encrypt_password:
        writer.encrypt(encrypt_password)
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def test_clean_pdf_extraction_succeeds() -> None:
    """A clean, unencrypted single-page PDF succeeds without quarantine."""
    pdf_bytes = _build_pdf_bytes(num_pages=1)
    result = extract_pdf_isolated(pdf_bytes, max_pages=10, max_chars=100_000, timeout_sec=10.0)
    assert result.quarantined is False
    assert result.quarantine_reason is None
    assert result.total_pages == 1
    assert len(result.pages) == 1
    assert len(result.pages[0].chunk_sha256) == 64


def test_encrypted_pdf_rejected_fail_closed() -> None:
    """Encrypted/password-protected PDFs must fail closed as HOSTILE_OR_MALFORMED_DOCUMENT."""
    pdf_bytes = _build_pdf_bytes(encrypt_password="secret-password")
    result = extract_pdf_isolated(pdf_bytes, timeout_sec=10.0)
    assert result.quarantined is True
    assert result.quarantine_reason == "HOSTILE_OR_MALFORMED_DOCUMENT"


def test_embedded_javascript_pdf_rejected() -> None:
    """PDFs containing /JavaScript must be rejected fail-closed."""
    base_pdf = _build_pdf_bytes(num_pages=1)
    js_pdf = base_pdf.replace(b"%%EOF", b"% /JavaScript (app.alert('xss'))\n%%EOF")
    result = extract_pdf_isolated(js_pdf, timeout_sec=10.0)
    assert result.quarantined is True
    assert result.quarantine_reason == "HOSTILE_OR_MALFORMED_DOCUMENT"


def test_pdf_worker_entrypoint_direct_branches() -> None:
    """Exercise _pdf_worker_entrypoint directly for deterministic branch coverage."""
    import queue

    from vendor_risk_auditor.ingestion.pdf_worker import _pdf_worker_entrypoint

    q_clean: queue.Queue[dict[str, Any]] = queue.Queue()
    _pdf_worker_entrypoint(_build_pdf_bytes(num_pages=1), 10, 10_000, 512, q_clean)
    assert q_clean.get_nowait()["quarantined"] is False

    q_enc: queue.Queue[dict[str, Any]] = queue.Queue()
    _pdf_worker_entrypoint(_build_pdf_bytes(encrypt_password="pw"), 10, 10_000, 512, q_enc)
    assert q_enc.get_nowait()["quarantine_reason"] == "HOSTILE_OR_MALFORMED_DOCUMENT"

    q_pages: queue.Queue[dict[str, Any]] = queue.Queue()
    _pdf_worker_entrypoint(_build_pdf_bytes(num_pages=3), 2, 10_000, 512, q_pages)
    assert q_pages.get_nowait()["quarantine_reason"] == "HOSTILE_OR_MALFORMED_DOCUMENT"

    q_bad: queue.Queue[dict[str, Any]] = queue.Queue()
    _pdf_worker_entrypoint(b"not-a-pdf", 10, 10_000, 512, q_bad)
    assert q_bad.get_nowait()["quarantine_reason"] == "HOSTILE_OR_MALFORMED_DOCUMENT"

    q_js: queue.Queue[dict[str, Any]] = queue.Queue()
    js_pdf = _build_pdf_bytes(num_pages=1).replace(b"%%EOF", b"% /JavaScript (1)\n%%EOF")
    _pdf_worker_entrypoint(js_pdf, 10, 10_000, 512, q_js)
    assert q_js.get_nowait()["quarantine_reason"] == "HOSTILE_OR_MALFORMED_DOCUMENT"

    import zlib

    big_stream = zlib.compress(b"BT /F1 12 Tf 10 100 Td (" + b"B" * 500 + b") Tj ET")
    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
        ),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        (
            f"5 0 obj\n<< /Length {len(big_stream)} /Filter /FlateDecode >>\nstream\n".encode(
                "ascii"
            )
            + big_stream
            + b"\nendstream\nendobj\n"
        ),
    ]
    b_io = io.BytesIO()
    b_io.write(b"%PDF-1.4\n")
    offs: list[int] = []
    for o in objs:
        offs.append(b_io.tell())
        b_io.write(o)
    xp = b_io.tell()
    b_io.write(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for o_off in offs:
        b_io.write(f"{o_off:010d} 00000 n \n".encode("ascii"))
    tr = f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xp}\n%%EOF\n"
    b_io.write(tr.encode("ascii"))

    q_chars: queue.Queue[dict[str, Any]] = queue.Queue()
    _pdf_worker_entrypoint(b_io.getvalue(), 10, 50, 512, q_chars)
    assert q_chars.get_nowait()["quarantine_reason"] == "HOSTILE_OR_MALFORMED_DOCUMENT"


@pytest.mark.parametrize("token", [b"/Launch", b"/EmbeddedFiles", b"/XFA"])
def test_forbidden_active_content_tokens_rejected(token: bytes) -> None:
    """PDFs containing /Launch, /EmbeddedFiles, or /XFA must be rejected fail-closed."""
    base_pdf = _build_pdf_bytes(num_pages=1)
    tainted_pdf = base_pdf.replace(b"%%EOF", f"% {token.decode('ascii')}\n%%EOF".encode())
    result = extract_pdf_isolated(tainted_pdf, timeout_sec=10.0)
    assert result.quarantined is True
    assert result.quarantine_reason == "HOSTILE_OR_MALFORMED_DOCUMENT"


def test_page_count_overflow_rejected() -> None:
    """PDFs exceeding PDF_MAX_PAGES must be rejected fail-closed."""
    pdf_bytes = _build_pdf_bytes(num_pages=6)
    result = extract_pdf_isolated(pdf_bytes, max_pages=5, timeout_sec=10.0)
    assert result.quarantined is True
    assert result.quarantine_reason == "HOSTILE_OR_MALFORMED_DOCUMENT"


def test_synthetic_flatedecode_bomb_char_overflow_rejected() -> None:
    """A high-expansion FlateDecode stream exceeding max_chars must be quarantined."""
    # Construct a minimal PDF with a compressed content stream containing > 5000 'A' chars.
    import zlib

    big_text = "A" * 5000
    stream_data = f"BT /F1 12 Tf 10 100 Td ({big_text}) Tj ET".encode("latin-1")
    compressed = zlib.compress(stream_data)

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
        ),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        (
            f"5 0 obj\n<< /Length {len(compressed)} /Filter /FlateDecode >>\nstream\n".encode(
                "ascii"
            )
            + compressed
            + b"\nendstream\nendobj\n"
        ),
    ]
    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n")
    offsets: list[int] = []
    for obj in objects:
        offsets.append(buf.tell())
        buf.write(obj)
    xref_pos = buf.tell()
    buf.write(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets:
        buf.write(f"{off:010d} 00000 n \n".encode("ascii"))
    trailer_str = (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n"
    )
    buf.write(trailer_str.encode("ascii"))

    result = extract_pdf_isolated(buf.getvalue(), max_chars=100, timeout_sec=10.0)
    assert result.quarantined is True
    assert result.quarantine_reason == "HOSTILE_OR_MALFORMED_DOCUMENT"


def test_worker_timeout_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """If child worker exceeds timeout_sec, parent kills it and fails closed."""

    class _SlowProcess:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.exitcode: int | None = None
            self._alive = True

        def start(self) -> None:
            self._alive = True

        def join(self, timeout: float | None = None) -> None:
            if timeout and timeout < 1.0:
                time.sleep(0.01)

        def is_alive(self) -> bool:
            return self._alive

        def terminate(self) -> None:
            self._alive = False

        def kill(self) -> None:
            self._alive = False

    class _FakeCtx:
        def Queue(self, maxsize: int = 1) -> Any:
            return object()

        def Process(self, *args: Any, **kwargs: Any) -> _SlowProcess:
            return _SlowProcess(*args, **kwargs)

    monkeypatch.setattr(
        "vendor_risk_auditor.ingestion.pdf_worker.multiprocessing.get_context",
        lambda _method: _FakeCtx(),
    )
    pdf_bytes = _build_pdf_bytes(num_pages=1)
    result = extract_pdf_isolated(pdf_bytes, timeout_sec=0.05)
    assert result.quarantined is True
    assert result.quarantine_reason == "HOSTILE_OR_MALFORMED_DOCUMENT"


async def test_async_pdf_isolation_valid_and_empty() -> None:
    """Async wrapper handles both empty payloads (fail-closed) and valid PDFs."""
    result_empty = await extract_pdf_isolated_async(b"")
    assert result_empty.quarantined is True
    assert result_empty.quarantine_reason == "HOSTILE_OR_MALFORMED_DOCUMENT"

    result_ok = await extract_pdf_isolated_async(_build_pdf_bytes(num_pages=1), timeout_sec=10.0)
    assert result_ok.quarantined is False
    assert result_ok.total_pages == 1


def test_pdf_worker_abnormal_exit_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Non-zero worker exitcode must fail closed as HOSTILE_OR_MALFORMED_DOCUMENT."""

    class _CrashProcess:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.exitcode = 137

        def start(self) -> None:
            pass

        def join(self, timeout: float | None = None) -> None:
            pass

        def is_alive(self) -> bool:
            return False

    class _EmptyQueue:
        def empty(self) -> bool:
            return True

    class _FakeCtx:
        def Queue(self, maxsize: int = 1) -> Any:
            return _EmptyQueue()

        def Process(self, *args: Any, **kwargs: Any) -> _CrashProcess:
            return _CrashProcess(*args, **kwargs)

    monkeypatch.setattr(
        "vendor_risk_auditor.ingestion.pdf_worker.multiprocessing.get_context",
        lambda _method: _FakeCtx(),
    )
    result = extract_pdf_isolated(_build_pdf_bytes(num_pages=1), timeout_sec=5.0)
    assert result.quarantined is True
    assert result.quarantine_reason == "HOSTILE_OR_MALFORMED_DOCUMENT"


def test_posix_memory_limit_uses_rlimit_data_not_rlimit_as(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """POSIX memory helper must configure RLIMIT_DATA (never RLIMIT_AS) and clamp hard limits."""
    import sys
    import types

    from vendor_risk_auditor.ingestion.pdf_worker import _configure_posix_memory_limit

    recorded: list[tuple[int, tuple[int, int]]] = []
    fake_resource = types.SimpleNamespace(
        RLIMIT_DATA=2,
        RLIMIT_AS=9,
        RLIM_INFINITY=-1,
        getrlimit=lambda _res: (-1, -1),
        setrlimit=lambda res, limits: recorded.append((res, limits)),
    )
    monkeypatch.setitem(sys.modules, "resource", fake_resource)

    _configure_posix_memory_limit(512)
    expected_bytes = 512 * 1024 * 1024
    assert recorded == [(2, (expected_bytes, expected_bytes))]

    # Verify container hard-limit clamping when hard < requested 512MB.
    recorded.clear()
    cap_bytes = 256 * 1024 * 1024
    fake_resource.getrlimit = lambda _res: (cap_bytes, cap_bytes)
    _configure_posix_memory_limit(512)
    assert recorded == [(2, (cap_bytes, cap_bytes))]


def test_rss_ceiling_enforced_and_quarantined(monkeypatch: pytest.MonkeyPatch) -> None:
    """Physical RSS > 512MB raises MemoryError and quarantines as HOSTILE_OR_MALFORMED_DOCUMENT."""
    import queue
    import sys
    import types

    from vendor_risk_auditor.ingestion.pdf_worker import (
        _enforce_rss_ceiling,
        _pdf_worker_entrypoint,
    )

    class _FakeProcess:
        def __init__(self, rss_bytes: int) -> None:
            self._rss = rss_bytes

        def memory_info(self) -> Any:
            return types.SimpleNamespace(rss=self._rss)

    # Exactly 512MB is allowed.
    monkeypatch.setitem(
        sys.modules,
        "psutil",
        types.SimpleNamespace(Process=lambda: _FakeProcess(512 * 1024 * 1024)),
    )
    _enforce_rss_ceiling(512)

    # 513MB breaches the 512MB physical RSS ceiling and quarantines the worker.
    monkeypatch.setitem(
        sys.modules,
        "psutil",
        types.SimpleNamespace(Process=lambda: _FakeProcess(513 * 1024 * 1024)),
    )
    with pytest.raises(MemoryError, match="exceeds 512MB ceiling"):
        _enforce_rss_ceiling(512)

    q_oom: queue.Queue[dict[str, Any]] = queue.Queue()
    _pdf_worker_entrypoint(_build_pdf_bytes(num_pages=1), 10, 10_000, 512, q_oom)
    payload = q_oom.get_nowait()
    assert payload["quarantined"] is True
    assert payload["quarantine_reason"] == "HOSTILE_OR_MALFORMED_DOCUMENT"
    assert "MemoryError" in payload["error"]


def test_pdf_worker_timeout_terminates_posix_process_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify POSIX process-group killpg is invoked on PDF worker timeout."""
    import os
    import queue
    import signal

    import vendor_risk_auditor.ingestion.pdf_worker as pw

    killed: list[tuple[int, int]] = []

    class _StubProc:
        pid = 42424
        exitcode = None

        def start(self) -> None:
            pass

        def join(self, timeout: float | None = None) -> None:
            pass

        def is_alive(self) -> bool:
            return True

        def terminate(self) -> None:
            pass

        def kill(self) -> None:
            pass

    class _StubCtx:
        def Queue(self, maxsize: int = 1) -> Any:
            return queue.Queue(maxsize=maxsize)

        def Process(self, *args: Any, **kwargs: Any) -> _StubProc:
            return _StubProc()

    monkeypatch.setattr(pw.multiprocessing, "get_context", lambda _mode: _StubCtx())
    monkeypatch.setattr(pw.os, "name", "posix")
    monkeypatch.setattr(
        os,
        "killpg",
        lambda pgid, sig: killed.append((pgid, int(sig))),
        raising=False,
    )

    res = extract_pdf_isolated(b"%PDF-1.4\n", timeout_sec=0.05)
    assert res.quarantined is True
    assert (42424, int(signal.SIGTERM)) in killed


def test_extract_pdf_isolated_async_enforces_shared_concurrency_cap() -> None:
    """Verify extract_pdf_isolated_async reuses a shared Semaphore per cap."""
    from vendor_risk_auditor.ingestion.pdf_worker import _get_shared_worker_semaphore

    s1 = _get_shared_worker_semaphore(2)
    s2 = _get_shared_worker_semaphore(2)
    assert s1 is s2
