"""Document CRUD, FTS5 BM25 search, anti-rot demotion, and worktree deduplication."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from ..anchors import normalize_anchors, normalize_priority
from ..models import DocSpec
from ..text_utils import (
    build_fts_queries,
    is_stale,
    normalize_aliases,
    normalize_tags,
    parse_json_str_list,
    parse_since_cutoff,
    tokenize_for_fts,
)

DEMOTED_STATUSES = frozenset({"deprecated", "superseded", "archived"})
DEMOTED_WEIGHT = 0.4
VALID_STATUSES = frozenset({"stable", "superseded", "deprecated", "archived"})


def normalize_origin_filter(origin: str | None) -> str | None:
    """Normalize origin filter ('local'|'project' -> 'project', 'global' -> 'global')."""
    if origin is None:
        return None
    low = origin.strip().lower()
    if not low:
        return None
    if low in ("local", "project"):
        return "project"
    if low == "global":
        return "global"
    raise ValueError(f"Invalid origin filter '{origin}'; expected local, project, or global.")


def get_existing_doc_hashes(conn: sqlite3.Connection, scope: str) -> dict[str, tuple[str, float]]:
    """Return map of doc_id -> (content_hash, mtime) for a given scope."""
    rows = conn.execute(
        "SELECT doc_id, content_hash, mtime FROM documents WHERE scope = ?",
        (scope,),
    ).fetchall()
    return {str(r["doc_id"]): (str(r["content_hash"]), float(r["mtime"])) for r in rows}


def get_existing_doc_paths(conn: sqlite3.Connection, scope: str) -> dict[str, tuple[str, float]]:
    """Return map of doc_id -> (path, mtime) for a given scope."""
    rows = conn.execute(
        "SELECT doc_id, path, mtime FROM documents WHERE scope = ?",
        (scope,),
    ).fetchall()
    return {str(r["doc_id"]): (str(r["path"]), float(r["mtime"])) for r in rows}


def delete_document(conn: sqlite3.Connection, doc_id: str) -> None:
    """Delete a document; FK cascade + trigger remove chunks and FTS5 rows."""
    conn.execute("DELETE FROM documents WHERE doc_id = ?", (doc_id,))


def upsert_document(conn: sqlite3.Connection, doc: DocSpec) -> None:
    """Insert or update a document via ON CONFLICT DO UPDATE and rebuild its FTS5 chunks."""
    conn.execute("DELETE FROM chunks WHERE doc_id = ?", (doc.doc_id,))
    tags_json = json.dumps(normalize_tags(doc.tags), ensure_ascii=False)
    aliases_list = normalize_aliases(doc.aliases)
    aliases_json = json.dumps(aliases_list, ensure_ascii=False)
    anchors_json = json.dumps(normalize_anchors(doc.anchors), ensure_ascii=False)
    priority = normalize_priority(doc.priority)
    conn.execute(
        """
        INSERT INTO documents(
            doc_id, card_id, scope, origin, project_root, repo_key,
            source, title, path, tags, source_session, source_ref,
            mtime, content_hash, updated_at, status, superseded_by, stale_after, verified_at,
            anchors, priority, aliases
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(doc_id) DO UPDATE SET
            card_id=excluded.card_id,
            scope=excluded.scope,
            origin=excluded.origin,
            project_root=excluded.project_root,
            repo_key=excluded.repo_key,
            source=excluded.source,
            title=excluded.title,
            path=excluded.path,
            tags=excluded.tags,
            source_session=excluded.source_session,
            source_ref=excluded.source_ref,
            mtime=excluded.mtime,
            content_hash=excluded.content_hash,
            updated_at=excluded.updated_at,
            status=excluded.status,
            superseded_by=excluded.superseded_by,
            stale_after=excluded.stale_after,
            verified_at=excluded.verified_at,
            anchors=excluded.anchors,
            priority=excluded.priority,
            aliases=excluded.aliases
        """,
        (
            doc.doc_id,
            doc.card_id,
            doc.scope,
            doc.origin,
            doc.project_root,
            doc.repo_key,
            doc.source,
            doc.title,
            doc.path,
            tags_json,
            doc.source_session,
            doc.source_ref,
            doc.mtime,
            doc.content_hash,
            doc.updated_at,
            doc.status or "stable",
            doc.superseded_by or "",
            doc.stale_after or "",
            doc.verified_at or "",
            anchors_json,
            priority,
            aliases_json,
        ),
    )

    # Index aliases alongside tags so aliases inherit the 1.5x BM25 tags column weight without FTS5 rebuild.
    fts_tags = tokenize_for_fts(" ".join([*doc.tags, *aliases_list]))
    fts_title = tokenize_for_fts(doc.title)
    for ch in doc.chunks:
        cur = conn.execute(
            """
            INSERT INTO chunks(doc_id, scope, chunk_idx, turn_start, turn_end, timestamp, raw_text, text_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (doc.doc_id, doc.scope, ch.chunk_idx, ch.turn_start, ch.turn_end, ch.timestamp, ch.raw_text, ch.text_hash),
        )
        conn.execute(
            "INSERT INTO chunks_fts(rowid, fts_text, tags, title) VALUES (?, ?, ?, ?)",
            (cur.lastrowid, tokenize_for_fts(ch.raw_text), fts_tags, fts_title),
        )


def _tags_match(doc_tags_json: str, required_tags: list[str]) -> bool:
    if not required_tags:
        return True
    try:
        doc_tags = {str(t).lower() for t in json.loads(doc_tags_json)}
    except ValueError:
        doc_tags = set()
    return all(req.lower() in doc_tags for req in required_tags)


def _build_hit(doc_row: sqlite3.Row, chunk_row: sqlite3.Row | None, score: float, match_type: str) -> dict[str, Any]:
    row_keys = set(doc_row.keys())
    tags_list = parse_json_str_list(doc_row["tags"])
    aliases_list = normalize_aliases(parse_json_str_list(doc_row["aliases"])) if "aliases" in row_keys else []
    anchors_list = normalize_anchors(parse_json_str_list(doc_row["anchors"])) if "anchors" in row_keys else []
    priority = normalize_priority(doc_row["priority"]) if "priority" in row_keys else "normal"
    stale_after = str(doc_row["stale_after"] or "")
    return {
        "doc_id": doc_row["doc_id"],
        "card_id": doc_row["card_id"],
        "scope": doc_row["scope"],
        "origin": doc_row["origin"],
        "project_root": doc_row["project_root"],
        "repo_key": doc_row["repo_key"],
        "source": doc_row["source"],
        "title": doc_row["title"],
        "path": doc_row["path"],
        "tags": tags_list,
        "aliases": aliases_list,
        "anchors": anchors_list,
        "priority": priority,
        "source_session": doc_row["source_session"],
        "source_ref": doc_row["source_ref"],
        "updated_at": doc_row["updated_at"],
        "status": str(doc_row["status"] or "stable"),
        "superseded_by": str(doc_row["superseded_by"] or ""),
        "stale_after": stale_after,
        "verified_at": str(doc_row["verified_at"] or ""),
        "is_stale": is_stale(stale_after),
        "chunk_id": chunk_row["chunk_id"] if chunk_row else None,
        "chunk_idx": chunk_row["chunk_idx"] if chunk_row and "chunk_idx" in chunk_row.keys() else 0,
        "turn_start": chunk_row["turn_start"] if chunk_row else None,
        "turn_end": chunk_row["turn_end"] if chunk_row else None,
        "timestamp": chunk_row["timestamp"] if chunk_row else "",
        "text": chunk_row["raw_text"] if chunk_row else "",
        "score": round(score, 6),
        "match_type": match_type,
    }


def dedupe_worktree_hits(
    hits: list[dict[str, Any]],
    current_repo_key: str,
    limit: int,
    *,
    collapse_docs: bool = True,
) -> list[dict[str, Any]]:
    """Deduplicate identical card_id entries across git worktrees while preserving chunks when uncollapsed."""
    chosen_doc_by_card: dict[str, tuple[str, bool]] = {}
    ordered: list[dict[str, Any]] = []
    for hit in hits:
        cid = str(hit.get("card_id") or "")
        did = str(hit.get("doc_id") or "")
        if not cid:
            ordered.append(hit)
            continue
        hit_local = bool(current_repo_key and hit.get("repo_key") == current_repo_key)
        prev = chosen_doc_by_card.get(cid)
        if prev is None:
            chosen_doc_by_card[cid] = (did, hit_local)
            ordered.append(hit)
            continue
        prev_did, prev_local = prev
        if did == prev_did:
            if not collapse_docs:
                ordered.append(hit)
            continue
        if hit_local and not prev_local:
            first_idx = next(
                (
                    idx
                    for idx, h in enumerate(ordered)
                    if str(h.get("card_id") or "") == cid and str(h.get("doc_id") or "") == prev_did
                ),
                None,
            )
            ordered = [
                h
                for h in ordered
                if not (str(h.get("card_id") or "") == cid and str(h.get("doc_id") or "") == prev_did)
            ]
            chosen_doc_by_card[cid] = (did, hit_local)
            if first_idx is not None:
                ordered.insert(first_idx, hit)
            else:
                ordered.append(hit)
    return ordered[:limit]


def collapse_by_doc(hits: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep the highest-scoring chunk per doc_id while recording matched chunk count."""
    best_by_doc: dict[str, dict[str, Any]] = {}
    counts: dict[str, int] = {}
    ordered: list[dict[str, Any]] = []
    for hit in hits:
        did = str(hit["doc_id"])
        counts[did] = counts.get(did, 0) + 1
        if did not in best_by_doc:
            best_by_doc[did] = hit
            ordered.append(hit)
    for did, hit in best_by_doc.items():
        hit["matched_chunks"] = counts[did]
    return ordered


def build_scope_where_clause(
    scope: str = "all",
    *,
    collection: str | None = None,
    included_collections: frozenset[str] | None = None,
) -> tuple[str, tuple[Any, ...]]:
    """Build SQL WHERE predicate and params for scope, collection, and include_in_all rules."""
    clean_col = collection.strip() if (collection and collection.strip()) else None
    clean_scope = (scope or "all").strip().lower()
    if clean_col is not None:
        if clean_scope in ("memory", "session"):
            raise ValueError(f"--collection '{clean_col}' cannot be used with --scope '{clean_scope}'.")
        return "d.scope = 'reference' AND LOWER(d.source) = LOWER(?)", (clean_col,)
    if clean_scope == "all":
        inc = sorted({c.strip().lower() for c in (included_collections or frozenset()) if c.strip()})
        if not inc:
            return "d.scope IN ('memory', 'session')", ()
        placeholders = ", ".join("?" for _ in inc)
        return (
            f"(d.scope IN ('memory', 'session') OR (d.scope = 'reference' AND LOWER(d.source) IN ({placeholders})))",
            tuple(inc),
        )
    if clean_scope in ("memory", "session", "reference"):
        return "d.scope = ?", (clean_scope,)
    raise ValueError(f"Invalid scope '{scope}'; expected all, memory, session, or reference.")


def _normalize_filter_params(
    *,
    card_type: str | None = None,
    status: str | None = None,
    origin: str | None = None,
    since: str | None = None,
) -> tuple[str | None, str | None, str | None, str | None]:
    type_val = card_type.strip() if (card_type and card_type.strip()) else None
    status_val: str | None = None
    if status and status.strip():
        clean_status = status.strip().lower()
        if clean_status not in VALID_STATUSES:
            opts = ", ".join(sorted(VALID_STATUSES))
            raise ValueError(f"Invalid status filter '{status}'; expected one of: {opts}.")
        status_val = clean_status
    origin_val = normalize_origin_filter(origin)
    since_val = parse_since_cutoff(since) if (since and since.strip()) else None
    return type_val, status_val, origin_val, since_val


def _run_fts_pass_counted(
    conn: sqlite3.Connection,
    match_expr: str,
    scope: str,
    req_tags: list[str],
    cand_limit: int,
    *,
    card_type: str | None = None,
    status: str | None = None,
    origin: str | None = None,
    since: str | None = None,
    collection: str | None = None,
    included_collections: frozenset[str] | None = None,
) -> tuple[list[dict[str, Any]], int]:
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
        SELECT f.rowid AS chunk_id, bm25(chunks_fts, 1.0, 1.5, 2.0) AS rank_score,
               c.chunk_idx, c.turn_start, c.turn_end, c.timestamp, c.raw_text, d.*
        FROM chunks_fts f
        JOIN chunks c ON c.chunk_id = f.rowid
        JOIN documents d ON d.doc_id = c.doc_id
        WHERE chunks_fts MATCH ?
          AND {scope_sql}
          AND (? IS NULL OR LOWER(d.source) = LOWER(?))
          AND (? IS NULL OR LOWER(d.status) = LOWER(?))
          AND (? IS NULL OR d.origin = ?)
          AND (? IS NULL OR d.updated_at >= ?)
        ORDER BY rank_score ASC
        LIMIT ?
    """  # noqa: S608
    params = (
        match_expr,
        *scope_params,
        type_val,
        type_val,
        status_val,
        status_val,
        origin_val,
        origin_val,
        since_val,
        since_val,
        cand_limit,
    )
    try:
        rows = conn.execute(sql, params).fetchall()
    except sqlite3.OperationalError:
        return [], 0

    scored: list[tuple[float, dict[str, Any]]] = []
    for row in rows:
        if not _tags_match(row["tags"], req_tags):
            continue
        row_status = str(row["status"] or "stable").lower()
        stale_flag = is_stale(row["stale_after"])
        mult = DEMOTED_WEIGHT if (row_status in DEMOTED_STATUSES or stale_flag) else 1.0
        score = max(0.0, -float(row["rank_score"])) * mult
        scored.append((score, _build_hit(row, row, score=score, match_type="fts")))

    scored.sort(key=lambda item: item[0], reverse=True)
    return [item[1] for item in scored], len(rows)


def _run_fts_pass(
    conn: sqlite3.Connection,
    match_expr: str,
    scope: str,
    req_tags: list[str],
    cand_limit: int,
    *,
    card_type: str | None = None,
    status: str | None = None,
    origin: str | None = None,
    since: str | None = None,
    collection: str | None = None,
    included_collections: frozenset[str] | None = None,
) -> list[dict[str, Any]]:
    hits, _ = _run_fts_pass_counted(
        conn,
        match_expr,
        scope,
        req_tags,
        cand_limit,
        card_type=card_type,
        status=status,
        origin=origin,
        since=since,
        collection=collection,
        included_collections=included_collections,
    )
    return hits


def _query_fts_stage(
    conn: sqlite3.Connection,
    match_expr: str,
    scope: str,
    req_tags: list[str],
    cand_limit: int,
    target_count: int,
    collapse_docs: bool,
    filter_kw: dict[str, Any],
) -> list[dict[str, Any]]:
    hits, raw_count = _run_fts_pass_counted(conn, match_expr, scope, req_tags, cand_limit, **filter_kw)
    if collapse_docs:
        hits = collapse_by_doc(hits)
    # Mitigate tag starvation when post-SQL tag filtering drops most of a saturated FTS window.
    if req_tags and raw_count >= cand_limit and len(hits) < target_count:
        expanded_limit = max(cand_limit * 4, 300)
        hits, _ = _run_fts_pass_counted(conn, match_expr, scope, req_tags, expanded_limit, **filter_kw)
        if collapse_docs:
            hits = collapse_by_doc(hits)
    return hits


def search_fts(
    conn: sqlite3.Connection,
    query: str,
    scope: str = "all",
    tags: list[str] | None = None,
    limit: int = 10,
    current_repo_key: str = "",
    collapse_docs: bool = True,
    *,
    card_type: str | None = None,
    status: str | None = None,
    origin: str | None = None,
    since: str | None = None,
    collection: str | None = None,
    included_collections: frozenset[str] | None = None,
) -> list[dict[str, Any]]:
    """Run AND-first/OR-fallback FTS5 BM25 search with SQL-pushed filters and anti-rot demotion."""
    and_expr, or_expr = build_fts_queries(query)
    if not or_expr:
        return []
    req_tags = tags or []
    cand_limit = max(limit * 6, 50)
    filter_kw: dict[str, Any] = {
        "card_type": card_type,
        "status": status,
        "origin": origin,
        "since": since,
        "collection": collection,
        "included_collections": included_collections,
    }

    raw_and = _query_fts_stage(conn, and_expr, scope, req_tags, cand_limit, limit, collapse_docs, filter_kw)
    primary = dedupe_worktree_hits(raw_and, current_repo_key, limit, collapse_docs=collapse_docs)

    if len(primary) >= limit or or_expr == and_expr:
        return primary[:limit]

    raw_or = _query_fts_stage(conn, or_expr, scope, req_tags, cand_limit, limit, collapse_docs, filter_kw)

    seen_doc_chunks = {(str(h["doc_id"]), h.get("chunk_id")) for h in primary}
    seen_docs = {str(h["doc_id"]) for h in primary}
    seen_cards = {str(h["card_id"]) for h in primary if h.get("card_id")}

    rem_candidates: list[dict[str, Any]] = []
    for hit in raw_or:
        did = str(hit["doc_id"])
        cid = str(hit.get("card_id") or "")
        if collapse_docs:
            if did in seen_docs or (cid and cid in seen_cards):
                continue
        elif (did, hit.get("chunk_id")) in seen_doc_chunks:
            continue
        rem_candidates.append(hit)

    fallback = dedupe_worktree_hits(
        rem_candidates,
        current_repo_key,
        limit - len(primary),
        collapse_docs=collapse_docs,
    )
    return (primary + fallback)[:limit]


def search_filtered(
    conn: sqlite3.Connection,
    scope: str = "all",
    tags: list[str] | None = None,
    *,
    card_type: str | None = None,
    status: str | None = None,
    origin: str | None = None,
    since: str | None = None,
    collection: str | None = None,
    included_collections: frozenset[str] | None = None,
    limit: int = 10,
    current_repo_key: str = "",
) -> list[dict[str, Any]]:
    """Return documents matching SQL metadata filters and required tags, ordered by updated_at DESC."""
    req_tags = tags or []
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
        SELECT d.*
        FROM documents d
        WHERE {scope_sql}
          AND (? IS NULL OR LOWER(d.source) = LOWER(?))
          AND (? IS NULL OR LOWER(d.status) = LOWER(?))
          AND (? IS NULL OR d.origin = ?)
          AND (? IS NULL OR d.updated_at >= ?)
        ORDER BY d.updated_at DESC
    """  # noqa: S608
    params = (
        *scope_params,
        type_val,
        type_val,
        status_val,
        status_val,
        origin_val,
        origin_val,
        since_val,
        since_val,
    )
    if limit <= 0:
        return []

    docs = conn.execute(sql, params).fetchall()

    # Deduplicate by card_id in-place before chunk lookups so multi-worktree copies never starve results.
    match_kind = "tag" if req_tags else "filter"
    selected: list[sqlite3.Row] = []
    chosen_by_card: dict[str, tuple[int, bool]] = {}
    pending_non_local = 0

    for doc in docs:
        if not _tags_match(doc["tags"], req_tags):
            continue
        cid = str(doc["card_id"] or "")
        if not cid:
            if len(selected) < limit:
                selected.append(doc)
        else:
            doc_local = bool(current_repo_key and str(doc["repo_key"] or "") == current_repo_key)
            prev = chosen_by_card.get(cid)
            if prev is None:
                if len(selected) < limit:
                    idx = len(selected)
                    selected.append(doc)
                    chosen_by_card[cid] = (idx, doc_local)
                    if current_repo_key and not doc_local:
                        pending_non_local += 1
            else:
                prev_idx, prev_local = prev
                if doc_local and not prev_local:
                    selected[prev_idx] = doc
                    chosen_by_card[cid] = (prev_idx, True)
                    pending_non_local -= 1

        if len(selected) >= limit and (not current_repo_key or pending_non_local == 0):
            break

    results: list[dict[str, Any]] = []
    for doc in selected[:limit]:
        first_chunk = conn.execute(
            "SELECT chunk_id, chunk_idx, raw_text, turn_start, turn_end, timestamp FROM chunks "
            "WHERE doc_id = ? ORDER BY chunk_idx ASC LIMIT 1",
            (doc["doc_id"],),
        ).fetchone()
        results.append(_build_hit(doc, first_chunk, score=1.0, match_type=match_kind))
    return results


def search_by_tags(
    conn: sqlite3.Connection,
    scope: str = "all",
    tags: list[str] | None = None,
    limit: int = 10,
    current_repo_key: str = "",
    *,
    collection: str | None = None,
    included_collections: frozenset[str] | None = None,
) -> list[dict[str, Any]]:
    """Return documents matching all required tags, ordered by updated_at DESC."""
    return search_filtered(
        conn,
        scope=scope,
        tags=tags,
        collection=collection,
        included_collections=included_collections,
        limit=limit,
        current_repo_key=current_repo_key,
    )


def resolve_document(conn: sqlite3.Connection, target: str) -> sqlite3.Row | None:
    """Resolve a document by exact doc_id, card_id, mem:global prefix, or unique substring."""
    clean = (target or "").strip()
    if not clean:
        return None
    for sql, param in (
        ("SELECT * FROM documents WHERE doc_id = ?", clean),
        ("SELECT * FROM documents WHERE card_id = ?", clean),
        ("SELECT * FROM documents WHERE doc_id = ?", f"mem:global:{clean}"),
    ):
        row = conn.execute(sql, (param,)).fetchone()
        if row is not None:
            return row
    escaped = clean.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    rows = conn.execute(
        "SELECT * FROM documents WHERE doc_id LIKE ? ESCAPE '\\' OR card_id LIKE ? ESCAPE '\\' LIMIT 5",
        (f"%{escaped}%", f"%{escaped}%"),
    ).fetchall()
    return rows[0] if len(rows) == 1 else None


def _title_tokens(text: str) -> set[str]:
    return {tok for tok in tokenize_for_fts(text).split() if len(tok) >= 2 or not tok.isascii()}


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    union = len(a | b)
    return len(a & b) / union if union else 0.0


def find_similar_memories(
    conn: sqlite3.Connection,
    title: str,
    content: str = "",
    limit: int = 5,
) -> dict[str, Any]:
    """Check active memories for exact or probable duplicates before adding a new card."""
    norm_title = " ".join(title.strip().lower().split())
    cand_tokens = _title_tokens(title)
    rows = conn.execute(
        "SELECT doc_id, card_id, title, tags, status FROM documents WHERE scope = 'memory'"
    ).fetchall()

    fts_hits = search_fts(conn, f"{title} {content[:240]}".strip(), scope="memory", limit=10)
    fts_doc_scores: dict[str, float] = {}
    for hit in fts_hits:
        did = str(hit["doc_id"])
        sc = float(hit["score"])
        if sc > fts_doc_scores.get(did, 0.0):
            fts_doc_scores[did] = sc

    matches: list[dict[str, Any]] = []
    for row in rows:
        if str(row["status"] or "stable").lower() in DEMOTED_STATUSES:
            continue
        other_title = str(row["title"] or "")
        other_norm = " ".join(other_title.strip().lower().split())
        sim = 1.0 if (norm_title and norm_title == other_norm) else _jaccard(cand_tokens, _title_tokens(other_title))
        bm25 = fts_doc_scores.get(row["doc_id"], 0.0)
        if sim >= 0.75:
            tier, reason = "exists", f"title match/overlap ({sim:.2f})"
        elif sim >= 0.45:
            tier, reason = "probable", f"partial title overlap ({sim:.2f})"
        else:
            continue
        matches.append(
            {
                "doc_id": row["doc_id"],
                "card_id": row["card_id"],
                "title": other_title,
                "similarity": round(sim, 3),
                "bm25": round(bm25, 3),
                "tier": tier,
                "reason": reason,
            }
        )

    matches.sort(key=lambda m: (m["tier"] == "exists", m["similarity"], m["bm25"]), reverse=True)
    safety = matches[0]["tier"] if matches else "clear"
    return {"create_safety": safety, "matches": matches[:limit]}


def expand_doc_context(conn: sqlite3.Connection, doc_id: str, chunk_idx: int) -> str:
    """Return adjacent chunks stitched together for expanded display."""
    rows = conn.execute(
        "SELECT chunk_idx, raw_text FROM chunks WHERE doc_id = ? AND chunk_idx BETWEEN ? AND ? ORDER BY chunk_idx ASC",
        (doc_id, max(0, chunk_idx - 1), chunk_idx + 1),
    ).fetchall()
    return "\n...\n".join(str(r["raw_text"]) for r in rows)
