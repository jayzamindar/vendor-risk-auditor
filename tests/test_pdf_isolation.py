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
