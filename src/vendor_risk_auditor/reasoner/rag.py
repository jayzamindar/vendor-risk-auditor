"""Hybrid Retrieval (SQLite FTS5 + numpy cosine RRF) and citation grounding."""

from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
from collections.abc import Sequence
from pathlib import Path

import numpy as np
from filelock import FileLock
from pydantic import BaseModel, ConfigDict, Field

from vendor_risk_auditor.guardrails.quarantine import validate_citation_span
from vendor_risk_auditor.models.telemetry import (
    CitationSpan,
    normalize_nfkc,
    validate_safe_identifier,
)

_FTS5_OPERATOR_WORDS = frozenset({"AND", "OR", "NOT", "NEAR"})
_TOKEN_EXTRACT_RE = re.compile(r"[A-Za-z0-9_]+")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")

_RAG_SCHEMA_VERSION = 2


class RetrievedChunk(BaseModel):
    """Tenant-scoped chunk returned by Hybrid RRF search."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    chunk_id: str
    tenant_id: str
    page_number: int = Field(ge=1)
    chunk_sha256: str
    canonical_text: str
    rrf_score: float = Field(ge=0.0)


def sanitize_and_normalize_chunk(raw_text: str) -> str:
    """Strip invisible control characters and apply Unicode NFKC normalization."""
    stripped = _CONTROL_CHAR_RE.sub("", raw_text)
    return normalize_nfkc(stripped)


def sanitize_fts5_query(raw_query: str) -> str:
    """Sanitize inbound FTS5 MATCH query into safe quoted token literals.

    Strips FTS5 boolean/proximity operators (`NEAR`, `OR`, `AND`, `NOT`, `:`,
    `-`, `*`, unmatched `"`) so malformed user input never raises
    `sqlite3.OperationalError`.
    """
    normalized = normalize_nfkc(raw_query)
    raw_tokens = _TOKEN_EXTRACT_RE.findall(normalized)
    safe_tokens: list[str] = []
    for token in raw_tokens:
        if token.upper() in _FTS5_OPERATOR_WORDS:
            continue
        safe_tokens.append(f'"{token}"')
    return " ".join(safe_tokens)


def _cosine_similarity_safe(vec_a: Sequence[float], vec_b: Sequence[float]) -> float | None:
    """Compute cosine similarity with finite, dimension, and >1e-12 norm guards."""
    if not vec_a or len(vec_a) != len(vec_b):
        return None
    if not (all(math.isfinite(x) for x in vec_a) and all(math.isfinite(x) for x in vec_b)):
        return None
    arr_a = np.asarray(vec_a, dtype=np.float64)
    arr_b = np.asarray(vec_b, dtype=np.float64)
    norm_a = float(np.linalg.norm(arr_a))
    norm_b = float(np.linalg.norm(arr_b))
    if norm_a <= 1e-12 or norm_b <= 1e-12:
        return None
    return float(np.dot(arr_a, arr_b) / (norm_a * norm_b))


def verify_grounded_citations(
    citations: Sequence[CitationSpan],
    retrieved_chunks: Sequence[RetrievedChunk],
    *,
    require_non_empty_context: bool = True,
) -> tuple[bool, str | None]:
    """Verify every CitationSpan against retrieved chunks; fail closed on any gap."""
    if require_non_empty_context and (not retrieved_chunks or not citations):
        return False, "UNGROUNDED_CITATION"

    chunks_by_id = {chunk.chunk_id: chunk for chunk in retrieved_chunks}
    for citation in citations:
        chunk = chunks_by_id.get(citation.chunk_id)
        if chunk is None:
            return False, "UNGROUNDED_CITATION"
        if citation.chunk_sha256.lower() != chunk.chunk_sha256.lower():
            return False, "UNGROUNDED_CITATION"
        if citation.page_number != chunk.page_number:
            return False, "UNGROUNDED_CITATION"
        if len(citation.span_text.strip()) < 12:
            return False, "UNGROUNDED_CITATION"
        if not validate_citation_span(citation, chunk.canonical_text):
            return False, "UNGROUNDED_CITATION"
    return True, None


class HybridRagRetriever:
    """SQLite WAL FTS5 + numpy cosine Hybrid RAG retriever with RRF (k=60)."""

    def __init__(
        self,
        db_path: Path = Path("data/vendor_rag.db"),
        filelock_timeout_sec: float = 10.0,
    ) -> None:
        self._db_path = db_path
        self._lock_path = db_path.with_suffix(".db.lock")
        self._filelock_timeout_sec = filelock_timeout_sec
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _write_lock(self) -> FileLock:
        return FileLock(str(self._lock_path), timeout=self._filelock_timeout_sec)

    def _init_schema(self) -> None:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._write_lock():
            conn = self._connect()
            try:
                version_row = conn.execute("PRAGMA user_version;").fetchone()
                current_version = int(version_row[0]) if version_row else 0
                if current_version < _RAG_SCHEMA_VERSION:
                    conn.execute("BEGIN IMMEDIATE;")
                    try:
                        if current_version == 0:
                            conn.execute(
                                """
                                CREATE TABLE IF NOT EXISTS rag_chunks (
                                    chunk_id TEXT NOT NULL,
                                    tenant_id TEXT NOT NULL,
                                    page_number INTEGER NOT NULL,
                                    chunk_sha256 TEXT NOT NULL,
                                    canonical_text TEXT NOT NULL,
                                    embedding_json TEXT NOT NULL,
                                    PRIMARY KEY (tenant_id, chunk_id)
                                )
                                """
                            )
                        else:
                            conn.execute(
                                """
                                CREATE TABLE IF NOT EXISTS rag_chunks_v2 (
                                    chunk_id TEXT NOT NULL,
                                    tenant_id TEXT NOT NULL,
                                    page_number INTEGER NOT NULL,
                                    chunk_sha256 TEXT NOT NULL,
                                    canonical_text TEXT NOT NULL,
                                    embedding_json TEXT NOT NULL,
                                    PRIMARY KEY (tenant_id, chunk_id)
                                )
                                """
                            )
                            conn.execute(
                                """
                                INSERT OR IGNORE INTO rag_chunks_v2 (
                                    chunk_id, tenant_id, page_number, chunk_sha256,
                                    canonical_text, embedding_json
                                )
                                SELECT chunk_id, tenant_id, page_number, chunk_sha256,
                                       canonical_text, embedding_json
                                FROM rag_chunks
                                """
                            )
                            conn.execute("DROP TABLE rag_chunks;")
                            conn.execute("ALTER TABLE rag_chunks_v2 RENAME TO rag_chunks;")
                        conn.execute(
                            """
                            CREATE INDEX IF NOT EXISTS idx_rag_chunks_tenant
                            ON rag_chunks(tenant_id)
                            """
                        )
                        conn.execute(
                            """
                            CREATE VIRTUAL TABLE IF NOT EXISTS rag_chunks_fts
                            USING fts5(
                                tenant_id UNINDEXED,
                                chunk_id UNINDEXED,
                                chunk_text
                            )
                            """
                        )
                        conn.execute(f"PRAGMA user_version = {_RAG_SCHEMA_VERSION};")
                        conn.execute("COMMIT;")
                    except Exception:
                        conn.execute("ROLLBACK;")
                        raise
            finally:
                conn.close()

    def ingest_chunk(
        self,
        *,
        tenant_id: str,
        chunk_id: str,
        page_number: int,
        raw_text: str,
        embedding: Sequence[float],
    ) -> str:
        """Normalize text via NFKC, compute SHA-256, and store in FTS5 + chunk table."""
        safe_tenant = validate_safe_identifier(tenant_id, "tenant_id")
        canonical_text = sanitize_and_normalize_chunk(raw_text)
        chunk_sha256 = hashlib.sha256(canonical_text.encode("utf-8")).hexdigest()
        emb_json = json.dumps([float(x) for x in embedding])

        with self._write_lock():
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    conn.execute(
                        "DELETE FROM rag_chunks_fts WHERE chunk_id = ? AND tenant_id = ?",
                        (chunk_id, safe_tenant),
                    )
                    conn.execute(
                        """
                        INSERT INTO rag_chunks (
                            chunk_id, tenant_id, page_number, chunk_sha256,
                            canonical_text, embedding_json
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        ON CONFLICT(tenant_id, chunk_id) DO UPDATE SET
                            page_number = excluded.page_number,
                            chunk_sha256 = excluded.chunk_sha256,
                            canonical_text = excluded.canonical_text,
                            embedding_json = excluded.embedding_json
                        """,
                        (
                            chunk_id,
                            safe_tenant,
                            page_number,
                            chunk_sha256,
                            canonical_text,
                            emb_json,
                        ),
                    )
                    conn.execute(
                        """
                        INSERT INTO rag_chunks_fts (tenant_id, chunk_id, chunk_text)
                        VALUES (?, ?, ?)
                        """,
                        (safe_tenant, chunk_id, canonical_text),
                    )
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()
        return chunk_sha256

    def search(
        self,
        *,
        tenant_id: str,
        query: str,
        query_embedding: Sequence[float],
        top_k: int = 5,
        rrf_k: int = 60,
    ) -> list[RetrievedChunk]:
        """Run tenant-pre-filtered FTS5 + cosine vector search fused via RRF (k=60)."""
        safe_tenant = validate_safe_identifier(tenant_id, "tenant_id")
        safe_fts_query = sanitize_fts5_query(query)
        candidate_limit = max(top_k * 4, 20)

        conn = self._connect()
        try:
            fts_ranks: dict[str, int] = {}
            if safe_fts_query:
                fts_rows = conn.execute(
                    """
                    SELECT chunk_id
                    FROM rag_chunks_fts
                    WHERE tenant_id = ? AND rag_chunks_fts MATCH ?
                    ORDER BY bm25(rag_chunks_fts)
                    LIMIT ?
                    """,
                    (safe_tenant, safe_fts_query, candidate_limit),
                ).fetchall()
                for rank_idx, row in enumerate(fts_rows, start=1):
                    fts_ranks[str(row["chunk_id"])] = rank_idx

            tenant_rows = conn.execute(
                """
                SELECT chunk_id, tenant_id, page_number, chunk_sha256,
                       canonical_text, embedding_json
                FROM rag_chunks
                WHERE tenant_id = ?
                """,
                (safe_tenant,),
            ).fetchall()
        finally:
            conn.close()

        row_map: dict[str, sqlite3.Row] = {}
        vector_scores: list[tuple[str, float]] = []
        for row in tenant_rows:
            cid = str(row["chunk_id"])
            row_map[cid] = row
            emb = json.loads(str(row["embedding_json"]))
            sim = _cosine_similarity_safe(query_embedding, emb)
            if sim is not None:
                vector_scores.append((cid, sim))

        vector_scores.sort(key=lambda item: item[1], reverse=True)
        vec_ranks: dict[str, int] = {
            cid: rank_idx
            for rank_idx, (cid, _) in enumerate(vector_scores[:candidate_limit], start=1)
        }

        all_candidate_ids = set(fts_ranks.keys()) | set(vec_ranks.keys())
        fused: list[RetrievedChunk] = []
        for cid in all_candidate_ids:
            row_opt = row_map.get(cid)
            if row_opt is None:
                continue
            score = 0.0
            if cid in fts_ranks:
                score += 1.0 / (rrf_k + fts_ranks[cid])
            if cid in vec_ranks:
                score += 1.0 / (rrf_k + vec_ranks[cid])
            fused.append(
                RetrievedChunk(
                    chunk_id=cid,
                    tenant_id=str(row_opt["tenant_id"]),
                    page_number=int(row_opt["page_number"]),
                    chunk_sha256=str(row_opt["chunk_sha256"]),
                    canonical_text=str(row_opt["canonical_text"]),
                    rrf_score=score,
                )
            )

        fused.sort(key=lambda item: item.rrf_score, reverse=True)
        return fused[:top_k]
