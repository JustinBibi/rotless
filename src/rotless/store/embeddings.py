"""Vector storage (Schema v4 chunk_embeddings), float32 BLOB packing, and cosine search."""

from __future__ import annotations

import math
import operator
import sqlite3
import sys
from array import array
from typing import Any

from .search import (
    _build_hit,
    _normalize_filter_params,
    _tags_match,
    build_scope_where_clause,
)


def has_embeddings_table(conn: sqlite3.Connection) -> bool:
    """Return True if the chunk_embeddings table exists (Schema v4+)."""
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'chunk_embeddings'"
    ).fetchone()
    return row is not None


def normalize_vector(vec: list[float] | tuple[float, ...]) -> list[float]:
    """L2-normalize a non-empty finite float vector."""
    if not vec:
        raise ValueError("Embedding vector cannot be empty.")
    vals = [float(x) for x in vec]
    if not all(math.isfinite(x) for x in vals):
        raise ValueError("Embedding vector contains non-finite value.")
    norm = math.sqrt(sum(x * x for x in vals))
    if norm <= 0.0 or not math.isfinite(norm):
        raise ValueError("Embedding vector has zero norm.")
    return [x / norm for x in vals]


def pack_vector(vec: list[float] | tuple[float, ...]) -> bytes:
    """L2-normalize and serialize a vector as little-endian IEEE 754 float32 bytes."""
    normed = normalize_vector(vec)
    arr = array("f", normed)
    if sys.byteorder != "little":
        arr.byteswap()
    return arr.tobytes()


def unpack_vector(blob: bytes) -> array[float]:
    """Deserialize little-endian float32 BLOB into an array('f')."""
    arr = array("f")
    arr.frombytes(blob)
    if sys.byteorder != "little":
        arr.byteswap()
    return arr


def dot_product(query_arr: array[float], candidate_blob: bytes) -> float | None:
    """Compute exact dot product between a normalized query array and packed float32 BLOB."""
    cand_arr = unpack_vector(candidate_blob)
    if len(cand_arr) != len(query_arr):
        return None
    return float(sum(map(operator.mul, query_arr, cand_arr)))


def lookup_cached_embeddings(
    conn: sqlite3.Connection,
    model: str,
    text_hashes: set[str],
) -> dict[str, tuple[int, bytes]]:
    """Fetch existing (dims, vector) keyed by text_hash for a given model."""
    if not text_hashes or not has_embeddings_table(conn):
        return {}
    hashes = sorted(text_hashes)
    cached: dict[str, tuple[int, bytes]] = {}
    batch_size = 500
    for idx in range(0, len(hashes), batch_size):
        batch = hashes[idx : idx + batch_size]
        placeholders = ", ".join("?" for _ in batch)
        # placeholders contains only static '?' tokens; values are parameterized.
        sql = f"SELECT text_hash, dims, vector FROM chunk_embeddings WHERE model = ? AND text_hash IN ({placeholders})"  # noqa: S608
        rows = conn.execute(sql, (model, *batch)).fetchall()
        for row in rows:
            th = str(row["text_hash"])
            if th not in cached:
                cached[th] = (int(row["dims"]), bytes(row["vector"]))
    return cached


def get_chunks_needing_embedding(
    conn: sqlite3.Connection,
    model: str,
    scopes: tuple[str, ...],
) -> list[dict[str, Any]]:
    """Return eligible chunks missing a matching (model, text_hash) embedding row."""
    if not scopes or not has_embeddings_table(conn):
        return []
    clean_scopes = sorted({s.strip().lower() for s in scopes if s.strip()})
    if not clean_scopes:
        return []
    placeholders = ", ".join("?" for _ in clean_scopes)
    # placeholders contains only static '?' tokens; scope values are parameterized.
    sql = f"""
        SELECT c.chunk_id, c.text_hash, c.raw_text
        FROM chunks c
        WHERE c.scope IN ({placeholders})
          AND NOT EXISTS (
              SELECT 1 FROM chunk_embeddings e
              WHERE e.chunk_id = c.chunk_id
                AND e.model = ?
                AND e.text_hash = c.text_hash
          )
        ORDER BY c.chunk_id ASC
    """  # noqa: S608
    rows = conn.execute(sql, (*clean_scopes, model)).fetchall()
    return [
        {"chunk_id": int(r["chunk_id"]), "text_hash": str(r["text_hash"]), "raw_text": str(r["raw_text"])}
        for r in rows
    ]


def upsert_chunk_embeddings(
    conn: sqlite3.Connection,
    model: str,
    rows: list[tuple[int, str, int, bytes]],
    created_at: str,
) -> None:
    """Insert or update (chunk_id, model, text_hash, dims, vector, created_at) rows if chunk still matches."""
    if not rows or not has_embeddings_table(conn):
        return
    conn.executemany(
        """
        INSERT INTO chunk_embeddings(chunk_id, model, text_hash, dims, vector, created_at)
        SELECT ?, ?, ?, ?, ?, ?
        WHERE EXISTS (SELECT 1 FROM chunks WHERE chunk_id = ? AND text_hash = ?)
        ON CONFLICT(chunk_id, model) DO UPDATE SET
            text_hash = excluded.text_hash,
            dims = excluded.dims,
            vector = excluded.vector,
            created_at = excluded.created_at
        """,
        [
            (chunk_id, model, text_hash, dims, sqlite3.Binary(vec_blob), created_at, chunk_id, text_hash)
            for chunk_id, text_hash, dims, vec_blob in rows
        ],
    )


def get_embedding_coverage(
    conn: sqlite3.Connection,
    model: str,
    scopes: tuple[str, ...],
) -> tuple[int, int]:
    """Return (embedded_chunks, eligible_chunks) for the configured retrieval scopes and model."""
    clean_scopes = sorted({s.strip().lower() for s in scopes if s.strip()})
    if not clean_scopes:
        return 0, 0
    placeholders = ", ".join("?" for _ in clean_scopes)
    # placeholders contains only static '?' tokens; scope values are parameterized.
    elig_sql = f"SELECT COUNT(*) FROM chunks WHERE scope IN ({placeholders})"  # noqa: S608
    eligible = int(conn.execute(elig_sql, tuple(clean_scopes)).fetchone()[0])
    if eligible == 0 or not has_embeddings_table(conn):
        return 0, eligible
    emb_sql = f"""
        SELECT COUNT(*)
        FROM chunks c
        JOIN chunk_embeddings e ON e.chunk_id = c.chunk_id
        WHERE c.scope IN ({placeholders})
          AND e.model = ?
          AND e.text_hash = c.text_hash
    """  # noqa: S608
    embedded = int(conn.execute(emb_sql, (*clean_scopes, model)).fetchone()[0])
    return embedded, eligible


def search_vector_candidates(
    conn: sqlite3.Connection,
    query_vec: list[float],
    model: str,
    *,
    scope: str = "all",
    tags: list[str] | None = None,
    card_type: str | None = None,
    status: str | None = None,
    origin: str | None = None,
    since: str | None = None,
    collection: str | None = None,
    included_collections: frozenset[str] | None = None,
    max_vector_chunks: int = 20000,
    top_k: int = 40,
) -> list[dict[str, Any]]:
    """Scan filtered chunk embeddings and return top-K chunks ranked by cosine similarity."""
    if not query_vec or top_k <= 0 or max_vector_chunks <= 0 or not has_embeddings_table(conn):
        return []
    norm_q = normalize_vector(query_vec)
    q_arr = array("f", norm_q)
    q_dims = len(q_arr)

    scope_sql, scope_params = build_scope_where_clause(
        scope,
        collection=collection,
        included_collections=included_collections,
    )
    type_val, status_val, origin_val, since_val = _normalize_filter_params(
        card_type=card_type,
        status=status,
        origin=origin,
        since=since,
    )
    # scope_sql only embeds static '?' placeholders; all filter values are bound via params.
    sql = f"""
        SELECT e.chunk_id, e.dims, e.vector,
               c.chunk_idx, c.turn_start, c.turn_end, c.timestamp, c.raw_text,
               d.*
        FROM chunk_embeddings e
        JOIN chunks c ON c.chunk_id = e.chunk_id
        JOIN documents d ON d.doc_id = c.doc_id
        WHERE e.model = ?
          AND e.dims = ?
          AND e.text_hash = c.text_hash
          AND {scope_sql}
          AND (? IS NULL OR LOWER(d.source) = LOWER(?))
          AND (? IS NULL OR LOWER(d.status) = LOWER(?))
          AND (? IS NULL OR d.origin = ?)
          AND (? IS NULL OR d.updated_at >= ?)
        ORDER BY d.updated_at DESC
        LIMIT ?
    """  # noqa: S608
    params = (
        model,
        q_dims,
        *scope_params,
        type_val,
        type_val,
        status_val,
        status_val,
        origin_val,
        origin_val,
        since_val,
        since_val,
        max_vector_chunks,
    )
    try:
        rows = conn.execute(sql, params).fetchall()
    except sqlite3.OperationalError:
        return []

    req_tags = tags or []
    scored: list[tuple[float, dict[str, Any]]] = []
    for row in rows:
        if not _tags_match(row["tags"], req_tags):
            continue
        sim = dot_product(q_arr, bytes(row["vector"]))
        if sim is None or not math.isfinite(sim):
            continue
        scored.append((sim, _build_hit(row, row, score=sim, match_type="vector")))

    scored.sort(key=lambda item: item[0], reverse=True)
    return [item[1] for item in scored[:top_k]]
