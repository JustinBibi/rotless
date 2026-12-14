"""Incremental and automatic lightweight synchronization with POSIX file locking."""

from __future__ import annotations

import math
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .config import RotlessConfig, ensure_private_dir
from .embedder import RetrievalBackendError, embed_texts
from .fs_atomic import file_lock, find_git_context, resolve_project_memories_dir, safe_iter_markdown, sha256_text
from .sources import collect_memories, collect_protected_source_sessions, collect_references, collect_sessions
from .store import (
    SCHEMA_VERSION,
    connect_ro,
    connect_rw,
    delete_document,
    get_chunks_needing_embedding,
    get_existing_doc_hashes,
    get_existing_doc_paths,
    get_sync_meta,
    is_project_trusted,
    list_registered_projects,
    lookup_cached_embeddings,
    pack_vector,
    remove_registered_project,
    set_sync_meta,
    upsert_chunk_embeddings,
    upsert_document,
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _emit_sync_warn(warn: Callable[[str], None] | None, msg: str) -> None:
    if warn is not None:
        warn(msg)
    else:
        print(f"[rotless] WARN: {msg}", file=sys.stderr)


def _restore_cached_chunk_vectors(
    conn: sqlite3.Connection,
    cfg: RotlessConfig,
    cached_vectors: dict[str, tuple[int, bytes]],
    now_iso: str,
) -> int:
    if not cached_vectors:
        return 0
    model = cfg.retrieval.embedding.model
    missing = get_chunks_needing_embedding(conn, model, cfg.retrieval.scopes)
    restored: list[tuple[int, str, int, bytes]] = []
    for ch in missing:
        hit = cached_vectors.get(ch["text_hash"])
        if hit is not None:
            dims, vec_blob = hit
            restored.append((ch["chunk_id"], ch["text_hash"], dims, vec_blob))
    if restored:
        upsert_chunk_embeddings(conn, model, restored, now_iso)
    return len(restored)


def _commit_embedding_batch(
    cfg: RotlessConfig,
    model: str,
    batch_rows: list[tuple[int, str, int, bytes]],
) -> None:
    """Persist one embedding batch in a short SQLite transaction outside network I/O."""
    now_iso = _now_iso()
    rw_conn = connect_rw(cfg.db_path)
    try:
        rw_conn.execute("BEGIN IMMEDIATE")
        upsert_chunk_embeddings(rw_conn, model, batch_rows, now_iso)
        rw_conn.commit()
    except BaseException:
        rw_conn.rollback()
        raise
    finally:
        rw_conn.close()


def _sync_missing_embeddings(
    cfg: RotlessConfig,
    *,
    warn: Callable[[str], None] | None,
    progress: Callable[[str], None] | None = None,
    sleep_fn: Callable[[float], None] | None = None,
) -> dict[str, Any]:
    eff_sleep = time.sleep if sleep_fn is None else sleep_fn
    emb_cfg = cfg.retrieval.embedding
    conn = connect_ro(cfg.db_path, busy_timeout_ms=1000)
    if conn is None:
        return {
            "embedded": 0,
            "remaining": 0,
            "batches_completed": 0,
            "batches_total": 0,
            "skipped_error": False,
        }
    try:
        missing = get_chunks_needing_embedding(conn, emb_cfg.model, cfg.retrieval.scopes)
    finally:
        conn.close()
    if not missing:
        return {
            "embedded": 0,
            "remaining": 0,
            "batches_completed": 0,
            "batches_total": 0,
            "skipped_error": False,
        }

    # Deduplicate by text_hash so identical chunk texts never call the embedding endpoint twice.
    by_hash: dict[str, list[int]] = {}
    hash_to_text: dict[str, str] = {}
    for ch in missing:
        th = ch["text_hash"]
        by_hash.setdefault(th, []).append(ch["chunk_id"])
        hash_to_text.setdefault(th, ch["raw_text"])

    unique_hashes = list(hash_to_text.keys())
    batch_size = max(1, emb_cfg.batch_size)
    total_batches = math.ceil(len(unique_hashes) / batch_size)
    total_chunks = len(missing)
    embedded_chunks = 0
    batches_completed = 0
    skipped_error = False

    for batch_idx, start in enumerate(range(0, len(unique_hashes), batch_size), 1):
        batch_hashes = unique_hashes[start : start + batch_size]
        batch_texts = [hash_to_text[h] for h in batch_hashes]

        def _on_retry(
            attempt: int,
            max_attempts: int,
            wait_sec: float,
            reason: str,
            _batch_idx: int = batch_idx,
        ) -> None:
            _emit_sync_warn(
                warn,
                f"embedding batch {_batch_idx}/{total_batches} got {reason}; "
                f"retrying in {wait_sec:.1f}s ({attempt}/{max_attempts})...",
            )

        try:
            vectors = embed_texts(
                emb_cfg,
                batch_texts,
                task=emb_cfg.document_task,
                max_retries=emb_cfg.max_retries,
                on_retry=_on_retry,
                sleep_fn=eff_sleep,
            )
            batch_rows: list[tuple[int, str, int, bytes]] = []
            for th, vec in zip(batch_hashes, vectors, strict=True):
                blob = pack_vector(vec)
                dims = len(vec)
                for cid in by_hash[th]:
                    batch_rows.append((cid, th, dims, blob))

            if batch_rows:
                _commit_embedding_batch(cfg, emb_cfg.model, batch_rows)
                embedded_chunks += len(batch_rows)
            batches_completed += 1

            if total_batches > 1 and progress is not None:
                progress(
                    f"[rotless] Embedding batch {batch_idx}/{total_batches} "
                    f"({embedded_chunks}/{total_chunks} chunks checkpointed)"
                )
            if batch_idx < total_batches and emb_cfg.batch_delay_ms > 0:
                eff_sleep(emb_cfg.batch_delay_ms / 1000.0)
        except RetrievalBackendError as exc:
            remaining = max(0, total_chunks - embedded_chunks)
            _emit_sync_warn(
                warn,
                f"embedding paused after {embedded_chunks}/{total_chunks} chunks "
                f"({remaining} remaining; run 'rotless sync' to resume): {exc}",
            )
            skipped_error = True
            break
        except KeyboardInterrupt:
            remaining = max(0, total_chunks - embedded_chunks)
            _emit_sync_warn(
                warn,
                f"embedding interrupted after {embedded_chunks}/{total_chunks} chunks "
                f"({remaining} remaining; checkpoint saved, run 'rotless sync' to resume).",
            )
            raise

    return {
        "embedded": embedded_chunks,
        "remaining": max(0, total_chunks - embedded_chunks),
        "batches_completed": batches_completed,
        "batches_total": total_batches,
        "skipped_error": skipped_error,
    }


def _run_sync_locked(
    cfg: RotlessConfig,
    *,
    scope: str = "all",
    collection: str | None = None,
    include_reference: bool = True,
    no_embed: bool = False,
    dry_run: bool = False,
    force: bool = False,
    warn: Callable[[str], None] | None = None,
) -> tuple[dict[str, Any], bool, int]:
    """Execute Phase 1 sync while caller holds cfg.sync_lock_path; return (summary, want_embed, restored_vecs)."""
    clean_col = (collection or "").strip() or None
    if clean_col is not None:
        if scope in ("memory", "session"):
            raise ValueError("--collection cannot be used with --scope memory or session.")
        if clean_col not in cfg.collections:
            raise ValueError(f"Unknown collection: {clean_col}")
        scopes = ["reference"]
    elif scope == "all":
        scopes = ["memory", "session"]
    else:
        scopes = [scope]

    conn = connect_rw(cfg.db_path)
    try:
        trusted = list_registered_projects(conn, trusted_only=True)
        prev_chunk_sig = get_sync_meta(conn, "chunk_config_sig")
        sig_changed = prev_chunk_sig is not None and prev_chunk_sig != cfg.chunk_config_sig
        prev_schema = get_sync_meta(conn, "indexed_schema_version")
        existing_map = {sc: get_existing_doc_hashes(conn, sc) for sc in scopes}
        if clean_col is None and scope == "all" and include_reference:
            existing_ref = get_existing_doc_hashes(conn, "reference")
            if cfg.collections or existing_ref:
                scopes.append("reference")
                existing_map["reference"] = existing_ref
        if clean_col is not None and "reference" in existing_map:
            prefix = f"ref:{clean_col}:"
            existing_map["reference"] = {
                did: val for did, val in existing_map["reference"].items() if did.startswith(prefix)
            }
    finally:
        conn.close()

    effective_force = force or sig_changed
    schema_upgraded = (
        prev_schema is not None
        and prev_schema.isdigit()
        and int(prev_schema) < 3
        and bool(existing_map.get("memory"))
    )
    collected: dict[str, tuple[list[Any], set[str], int, list[str]]] = {}
    protected = collect_protected_source_sessions(cfg, trusted) if "session" in scopes else set()

    for sc in scopes:
        if sc == "memory":
            docs, active_ids, skipped, missing_projs = collect_memories(
                cfg,
                existing_map[sc],
                trusted,
                force=effective_force or schema_upgraded,
                warn=warn,
            )
            collected[sc] = (docs, active_ids, skipped, missing_projs)
        elif sc == "reference":
            docs, active_ids, skipped = collect_references(
                cfg,
                existing_map[sc],
                collection_name=clean_col,
                force=effective_force,
                warn=warn,
            )
            collected[sc] = (docs, active_ids, skipped, [])
        else:
            docs, active_ids, skipped = collect_sessions(
                cfg,
                existing_map[sc],
                protected,
                force=effective_force,
                warn=warn,
            )
            collected[sc] = (docs, active_ids, skipped, [])

    summary: dict[str, Any] = {"dry_run": dry_run, "scopes": {}, "total_upserted": 0, "total_removed": 0}
    if dry_run:
        for sc, (docs, active_ids, skipped, missing_projs) in collected.items():
            stale_ids = [did for did in existing_map[sc] if did not in active_ids]
            summary["scopes"][sc] = {
                "updated": len(docs),
                "skipped": skipped,
                "removed": len(stale_ids),
                "missing_projects": len(missing_projs),
            }
        return summary, False, 0

    want_embed = (not dry_run) and (not no_embed) and cfg.retrieval.mode == "hybrid"
    candidate_hashes: set[str] = set()
    if want_embed:
        elig_scopes = set(cfg.retrieval.scopes)
        for sc, (docs, _, _, _) in collected.items():
            if sc in elig_scopes:
                for doc in docs:
                    for ch in doc.chunks:
                        candidate_hashes.add(ch.text_hash)

    conn = connect_rw(cfg.db_path)
    try:
        # Snapshot matching (model, text_hash) vectors before upsert_document triggers ON DELETE CASCADE.
        cached_vectors = (
            lookup_cached_embeddings(conn, cfg.retrieval.embedding.model, candidate_hashes)
            if candidate_hashes
            else {}
        )
        conn.execute("BEGIN IMMEDIATE")
        for sc, (docs, active_ids, skipped, missing_projs) in collected.items():
            for missing_root in missing_projs:
                remove_registered_project(conn, missing_root)
            stale_ids = [did for did in existing_map[sc] if did not in active_ids]
            for did in stale_ids:
                delete_document(conn, did)
            for doc in docs:
                upsert_document(conn, doc)
            set_sync_meta(conn, f"last_sync:{sc}", _now_iso())
            summary["scopes"][sc] = {
                "updated": len(docs),
                "skipped": skipped,
                "removed": len(stale_ids),
                "missing_projects": len(missing_projs),
            }
            summary["total_upserted"] += len(docs)
            summary["total_removed"] += len(stale_ids)
        restored_vecs = _restore_cached_chunk_vectors(conn, cfg, cached_vectors, _now_iso()) if want_embed else 0
        set_sync_meta(conn, "chunk_config_sig", cfg.chunk_config_sig)
        if "memory" in collected or prev_schema is None:
            set_sync_meta(conn, "indexed_schema_version", str(SCHEMA_VERSION))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    return summary, want_embed, restored_vecs


def run_sync(
    cfg: RotlessConfig,
    *,
    scope: str = "all",
    collection: str | None = None,
    include_reference: bool = True,
    no_embed: bool = False,
    dry_run: bool = False,
    force: bool = False,
    warn: Callable[[str], None] | None = None,
    progress: Callable[[str], None] | None = None,
    sleep_fn: Callable[[float], None] | None = None,
    lock_held: bool = False,
) -> dict[str, Any]:
    """Incrementally synchronize memory vaults, sessions, and/or external reference collections."""
    ensure_private_dir(cfg.data_dir)
    if lock_held:
        summary, want_embed, restored_vecs = _run_sync_locked(
            cfg,
            scope=scope,
            collection=collection,
            include_reference=include_reference,
            no_embed=no_embed,
            dry_run=dry_run,
            force=force,
            warn=warn,
        )
    else:
        with file_lock(cfg.sync_lock_path):
            summary, want_embed, restored_vecs = _run_sync_locked(
                cfg,
                scope=scope,
                collection=collection,
                include_reference=include_reference,
                no_embed=no_embed,
                dry_run=dry_run,
                force=force,
                warn=warn,
            )

    if want_embed:
        # Run embedding HTTP I/O under a dedicated lock so vault writes and auto-sync remain unblocked.
        with file_lock(cfg.data_dir / ".embed.lock"):
            emb_res = _sync_missing_embeddings(cfg, warn=warn, progress=progress, sleep_fn=sleep_fn)
        summary["embedding"] = {
            "reused": restored_vecs,
            "embedded": emb_res["embedded"],
            "remaining": emb_res["remaining"],
            "batches_completed": emb_res["batches_completed"],
            "batches_total": emb_res["batches_total"],
            "skipped_error": emb_res["skipped_error"],
        }
    return summary


def _norm_path(path_str: str) -> str:
    try:
        return str(Path(path_str).resolve())
    except OSError:
        return path_str


def _dir_needs_sync(
    mem_dir: Path | None,
    existing_path_mtimes: dict[str, float],
    *,
    max_files: int = 2000,
    max_bytes: int = 262144,
) -> bool:
    if mem_dir is None or not mem_dir.is_dir():
        return bool(existing_path_mtimes)
    files = safe_iter_markdown(mem_dir, max_files=max_files, max_bytes=max_bytes)
    disk_mtimes: dict[str, float] = {}
    for fpath in files:
        try:
            disk_mtimes[str(fpath.resolve())] = fpath.stat().st_mtime
        except OSError:
            continue
    if set(disk_mtimes.keys()) != set(existing_path_mtimes.keys()):
        return True
    for pstr, mtime in disk_mtimes.items():
        if abs(mtime - existing_path_mtimes[pstr]) > 1e-3:
            return True
    return False


def maybe_auto_sync(
    cfg: RotlessConfig,
    *,
    scope: str = "memory",
    cwd: Path | None = None,
    warn: Callable[[str], None] | None = None,
) -> bool:
    """Trigger incremental sync when DB is absent or memory files changed on disk (never scans reference)."""
    if scope == "reference":
        return False
    if not cfg.db_path.is_file():
        if scope == "memory" and not cfg.memories_dir.is_dir():
            git_ctx = find_git_context(cwd)
            if git_ctx is None:
                return False
        run_sync(cfg, scope=scope, include_reference=False, no_embed=True, warn=warn)
        return True

    if scope in ("session", "all"):
        run_sync(cfg, scope=scope, include_reference=False, no_embed=True, warn=warn)
        return True

    conn = connect_ro(cfg.db_path, busy_timeout_ms=200)
    if conn is None:
        run_sync(cfg, scope=scope, include_reference=False, no_embed=True, warn=warn)
        return True
    try:
        existing_paths = get_existing_doc_paths(conn, "memory")
        trusted = list_registered_projects(conn, trusted_only=True)
        git_ctx = find_git_context(cwd)
        current_trusted = bool(git_ctx and is_project_trusted(conn, git_ctx[0]))
        db_user_ver = int(conn.execute("PRAGMA user_version").fetchone()[0])
        try:
            indexed_schema = get_sync_meta(conn, "indexed_schema_version")
        except sqlite3.Error:
            indexed_schema = None
    finally:
        conn.close()

    needs_schema_reindex = bool(
        existing_paths
        and (
            db_user_ver < SCHEMA_VERSION
            or (indexed_schema is not None and indexed_schema != str(SCHEMA_VERSION))
        )
    )
    if needs_schema_reindex:
        run_sync(cfg, scope="memory", include_reference=False, no_embed=True, warn=warn)
        return True

    global_existing = {
        _norm_path(p): mt for k, (p, mt) in existing_paths.items() if k.startswith("mem:global:")
    }
    if _dir_needs_sync(cfg.memories_dir, global_existing, max_files=2000, max_bytes=262144):
        run_sync(cfg, scope="memory", include_reference=False, no_embed=True, warn=warn)
        return True

    for proj in trusted:
        root = str(proj.get("project_root") or "")
        if not root:
            continue
        if not Path(root).exists():
            run_sync(cfg, scope="memory", include_reference=False, no_embed=True, warn=warn)
            return True
        proj_prefix = f"mem:proj:{sha256_text(root)[:8]}:"
        proj_existing = {
            _norm_path(p): mt for k, (p, mt) in existing_paths.items() if k.startswith(proj_prefix)
        }
        mem_dir = resolve_project_memories_dir(Path(root))
        if _dir_needs_sync(mem_dir, proj_existing, max_files=200, max_bytes=65536):
            run_sync(cfg, scope="memory", include_reference=False, no_embed=True, warn=warn)
            return True

    if current_trusted and git_ctx is not None:
        mem_dir = resolve_project_memories_dir(git_ctx[0])
        cur_prefix = f"mem:proj:{sha256_text(str(git_ctx[0].resolve()))[:8]}:"
        cur_existing = {
            _norm_path(p): mt for k, (p, mt) in existing_paths.items() if k.startswith(cur_prefix)
        }
        if _dir_needs_sync(mem_dir, cur_existing, max_files=200, max_bytes=65536):
            run_sync(cfg, scope="memory", include_reference=False, no_embed=True, warn=warn)
            return True
    return False
