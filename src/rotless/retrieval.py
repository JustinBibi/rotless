"""Hybrid semantic retrieval orchestration: FTS5 + Vector RRF fusion + optional Rerank (Layer 3)."""

from __future__ import annotations

import sqlite3
from typing import Any

from .config import RotlessConfig
from .embedder import RetrievalBackendError, embed_texts, rerank_documents
from .store import (
    DEMOTED_STATUSES,
    DEMOTED_WEIGHT,
    collapse_by_doc,
    dedupe_worktree_hits,
    expand_doc_context,
    has_embeddings_table,
    search_filtered,
    search_fts,
    search_vector_candidates,
)


def _anti_rot_multiplier(hit: dict[str, Any]) -> float:
    status = str(hit.get("status") or "stable").lower()
    if status in DEMOTED_STATUSES or bool(hit.get("is_stale")):
        return DEMOTED_WEIGHT
    return 1.0


def _attach_expanded(conn: sqlite3.Connection, hits: list[dict[str, Any]]) -> None:
    for hit in hits:
        hit["expanded_text"] = expand_doc_context(conn, str(hit["doc_id"]), int(hit.get("chunk_idx") or 0))


def _fuse_rrf(
    fts_hits: list[dict[str, Any]],
    vec_hits: list[dict[str, Any]],
    *,
    rrf_k: int,
    fts_weight: float,
    vector_weight: float,
    current_repo_key: str,
) -> list[dict[str, Any]]:
    fts_ranks: dict[int, tuple[int, dict[str, Any]]] = {}
    for rank, hit in enumerate(fts_hits, 1):
        cid = hit.get("chunk_id")
        if cid is not None and int(cid) not in fts_ranks:
            fts_ranks[int(cid)] = (rank, hit)

    vec_ranks: dict[int, tuple[int, dict[str, Any]]] = {}
    for rank, hit in enumerate(vec_hits, 1):
        cid = hit.get("chunk_id")
        if cid is not None and int(cid) not in vec_ranks:
            vec_ranks[int(cid)] = (rank, hit)

    fused: list[dict[str, Any]] = []
    for cid in set(fts_ranks) | set(vec_ranks):
        r_fts, f_hit = fts_ranks.get(cid, (None, None))
        r_vec, v_hit = vec_ranks.get(cid, (None, None))
        base = dict(f_hit or v_hit)
        rrf_score = 0.0
        if r_fts is not None:
            rrf_score += fts_weight / (rrf_k + r_fts)
        if r_vec is not None:
            rrf_score += vector_weight / (rrf_k + r_vec)
        mult = _anti_rot_multiplier(base)
        local_tie = 1e-6 if (current_repo_key and base.get("repo_key") == current_repo_key) else 0.0
        base["score"] = round(rrf_score * mult + local_tie, 6)
        base["match_type"] = "hybrid"
        fused.append(base)

    fused.sort(key=lambda h: float(h.get("score") or 0.0), reverse=True)
    return fused


def validate_rerank_request(cfg: RotlessConfig, query: str, *, rerank: bool | None) -> None:
    """Fail fast when an explicit --rerank / rerank=true request lacks a query or rerank endpoint config."""
    if rerank is not True:
        return
    if not (query or "").strip():
        raise ValueError("--rerank requires a non-empty search query.")
    if not cfg.retrieval.rerank.base_url.strip() or not cfg.retrieval.rerank.model.strip():
        raise ValueError(
            "Rerank requested (--rerank / rerank=true), but [retrieval.rerank].base_url and model are not configured."
        )


def _apply_rerank(
    cfg: RotlessConfig,
    query: str,
    candidates: list[dict[str, Any]],
    *,
    current_repo_key: str,
    mode_label: str = "hybrid+rerank",
) -> tuple[list[dict[str, Any]], bool, str]:
    top_n = max(1, cfg.retrieval.rerank.top_n)
    pool = candidates[:top_n]
    tail = candidates[top_n:]
    docs = [f"{h.get('title', '')}\n{h.get('text', '')}".strip() for h in pool]
    try:
        ranked = rerank_documents(cfg.retrieval.rerank, query, docs)
    except RetrievalBackendError as exc:
        return candidates, False, f"rerank fallback: {exc}"

    if pool and not ranked:
        return candidates, False, "rerank fallback: endpoint returned 0 scored items"

    seen: set[int] = set()
    reranked_pool: list[dict[str, Any]] = []
    for idx, rel_score in ranked:
        seen.add(idx)
        item = dict(pool[idx])
        mult = _anti_rot_multiplier(item)
        adj = rel_score * mult if rel_score >= 0.0 else rel_score / mult
        local_tie = 1e-6 if (current_repo_key and item.get("repo_key") == current_repo_key) else 0.0
        item["score"] = round(adj + local_tie, 6)
        item["match_type"] = mode_label
        reranked_pool.append(item)

    reranked_pool.sort(key=lambda h: float(h.get("score") or 0.0), reverse=True)
    for idx, item in enumerate(pool):
        if idx not in seen:
            reranked_pool.append(item)
    return [*reranked_pool, *tail], True, ""


def search_hybrid(
    conn: sqlite3.Connection,
    cfg: RotlessConfig,
    query: str,
    *,
    scope: str = "all",
    tags: list[str] | None = None,
    card_type: str | None = None,
    status: str | None = None,
    origin: str | None = None,
    since: str | None = None,
    collection: str | None = None,
    included_collections: frozenset[str] | None = None,
    limit: int = 10,
    expand: bool = False,
    collapse_docs: bool = True,
    current_repo_key: str = "",
    no_hybrid: bool = False,
    rerank: bool | None = None,
) -> dict[str, Any]:
    """Run orthogonal retrieval across fts, fts+rerank, hybrid, and hybrid+rerank modes."""
    clean_query = (query or "").strip()
    validate_rerank_request(cfg, clean_query, rerank=rerank)
    effective_rerank = cfg.retrieval.rerank.enabled if rerank is None else rerank

    filter_kw: dict[str, Any] = {
        "card_type": card_type,
        "status": status,
        "origin": origin,
        "since": since,
        "collection": collection,
        "included_collections": included_collections,
    }
    if not clean_query:
        hits = search_filtered(
            conn,
            scope=scope,
            tags=tags,
            limit=limit,
            current_repo_key=current_repo_key,
            **filter_kw,
        )
        if expand:
            _attach_expanded(conn, hits)
        return {"hits": hits, "retrieval_mode": "fts", "fallback_reason": ""}

    def _run_fts_path(fallback_reason: str = "") -> dict[str, Any]:
        pool_limit = max(limit, cfg.retrieval.rerank.top_n) if effective_rerank else limit
        hits = search_fts(
            conn,
            clean_query,
            scope=scope,
            tags=tags,
            limit=pool_limit,
            current_repo_key=current_repo_key,
            collapse_docs=collapse_docs,
            **filter_kw,
        )
        mode = "fts"
        reasons = [fallback_reason] if fallback_reason else []
        if effective_rerank and len(hits) > 1:
            hits, reranked_ok, rerank_reason = _apply_rerank(
                cfg,
                clean_query,
                hits,
                current_repo_key=current_repo_key,
                mode_label="fts+rerank",
            )
            if reranked_ok:
                mode = "fts+rerank"
            elif rerank_reason:
                reasons.append(rerank_reason)
        final_hits = hits[:limit]
        if expand:
            _attach_expanded(conn, final_hits)
        return {"hits": final_hits, "retrieval_mode": mode, "fallback_reason": "; ".join(reasons)}

    if no_hybrid or cfg.retrieval.mode != "hybrid":
        return _run_fts_path()

    if not has_embeddings_table(conn):
        return _run_fts_path("chunk_embeddings table missing (schema < 4)")

    pool_limit = max(limit, cfg.retrieval.rerank.top_n) if effective_rerank else limit
    cand_limit = max(pool_limit * 4, 40)
    fts_pool = search_fts(
        conn,
        clean_query,
        scope=scope,
        tags=tags,
        limit=cand_limit,
        current_repo_key=current_repo_key,
        collapse_docs=False,
        **filter_kw,
    )

    try:
        q_vecs = embed_texts(
            cfg.retrieval.embedding,
            [clean_query],
            task=cfg.retrieval.embedding.query_task,
            max_retries=0,
        )
    except RetrievalBackendError as exc:
        return _run_fts_path(str(exc))

    if not q_vecs:
        return _run_fts_path("empty query embedding")

    vec_pool = search_vector_candidates(
        conn,
        q_vecs[0],
        cfg.retrieval.embedding.model,
        scope=scope,
        tags=tags,
        card_type=card_type,
        status=status,
        origin=origin,
        since=since,
        collection=collection,
        included_collections=included_collections,
        max_vector_chunks=cfg.retrieval.max_vector_chunks,
        top_k=cand_limit,
    )

    if not vec_pool and not fts_pool:
        return {"hits": [], "retrieval_mode": "hybrid", "fallback_reason": ""}
    if not vec_pool:
        return _run_fts_path("no matching embeddings indexed")

    fused = _fuse_rrf(
        fts_pool,
        vec_pool,
        rrf_k=cfg.retrieval.rrf_k,
        fts_weight=cfg.retrieval.fts_weight,
        vector_weight=cfg.retrieval.vector_weight,
        current_repo_key=current_repo_key,
    )
    if collapse_docs:
        fused = collapse_by_doc(fused)
    deduped = dedupe_worktree_hits(fused, current_repo_key, pool_limit, collapse_docs=collapse_docs)

    retrieval_mode = "hybrid"
    fallback_reason = ""
    if effective_rerank and len(deduped) > 1:
        deduped, reranked_ok, rerank_reason = _apply_rerank(
            cfg,
            clean_query,
            deduped,
            current_repo_key=current_repo_key,
            mode_label="hybrid+rerank",
        )
        if reranked_ok:
            retrieval_mode = "hybrid+rerank"
        else:
            fallback_reason = rerank_reason

    final_hits = deduped[:limit]
    if expand:
        _attach_expanded(conn, final_hits)
    return {
        "hits": final_hits,
        "retrieval_mode": retrieval_mode,
        "fallback_reason": fallback_reason,
    }
