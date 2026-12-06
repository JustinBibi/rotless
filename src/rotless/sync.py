"""Incremental and automatic lightweight synchronization with POSIX file locking."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .config import RotlessConfig, ensure_private_dir
from .fs_atomic import file_lock, find_git_context, safe_iter_markdown
from .sources import collect_memories, collect_protected_source_sessions, collect_sessions
from .store import (
    connect_ro,
    connect_rw,
    delete_document,
    get_existing_doc_hashes,
    get_sync_meta,
    is_project_trusted,
    list_registered_projects,
    remove_registered_project,
    set_sync_meta,
    upsert_document,
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_sync(
    cfg: RotlessConfig,
    *,
    scope: str = "all",
    dry_run: bool = False,
    force: bool = False,
    warn: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Incrementally synchronize memory vaults and/or cross-agent sessions."""
    ensure_private_dir(cfg.data_dir)
    scopes = ["memory", "session"] if scope == "all" else [scope]

    with file_lock(cfg.sync_lock_path):
        conn = connect_rw(cfg.db_path)
        try:
            trusted = list_registered_projects(conn, trusted_only=True)
            prev_chunk_sig = get_sync_meta(conn, "chunk_config_sig")
            sig_changed = prev_chunk_sig is not None and prev_chunk_sig != cfg.chunk_config_sig
            existing_map = {sc: get_existing_doc_hashes(conn, sc) for sc in scopes}
        finally:
            conn.close()

        effective_force = force or sig_changed
        collected: dict[str, tuple[list[Any], set[str], int, list[str]]] = {}
        protected = collect_protected_source_sessions(cfg, trusted) if "session" in scopes else set()

        for sc in scopes:
            if sc == "memory":
                docs, active_ids, skipped, missing_projs = collect_memories(
                    cfg,
                    existing_map[sc],
                    trusted,
                    force=effective_force,
                    warn=warn,
                )
                collected[sc] = (docs, active_ids, skipped, missing_projs)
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
            return summary

        conn = connect_rw(cfg.db_path)
        try:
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
            set_sync_meta(conn, "chunk_config_sig", cfg.chunk_config_sig)
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
        return summary


def _dir_needs_sync(mem_dir: Path, existing_docs: dict[str, tuple[str, float]]) -> bool:
    if not mem_dir.is_dir():
        return False
    files = safe_iter_markdown(mem_dir, max_files=2000, max_bytes=262144)
    seen_paths = 0
    latest_existing = max((mt for _, mt in existing_docs.values()), default=0.0)
    for fpath in files:
        seen_paths += 1
        try:
            if fpath.stat().st_mtime > latest_existing + 1e-3:
                return True
        except OSError:
            continue
    return seen_paths != len(existing_docs)


def maybe_auto_sync(
    cfg: RotlessConfig,
    *,
    scope: str = "memory",
    cwd: Path | None = None,
    warn: Callable[[str], None] | None = None,
) -> bool:
    """Trigger incremental sync when DB is absent or memory files changed on disk."""
    if not cfg.db_path.is_file():
        if scope == "memory" and not cfg.memories_dir.is_dir():
            git_ctx = find_git_context(cwd)
            if git_ctx is None:
                return False
        run_sync(cfg, scope=scope, warn=warn)
        return True

    if scope in ("session", "all"):
        run_sync(cfg, scope=scope, warn=warn)
        return True

    conn = connect_ro(cfg.db_path, busy_timeout_ms=200)
    if conn is None:
        run_sync(cfg, scope=scope, warn=warn)
        return True
    try:
        existing = get_existing_doc_hashes(conn, "memory")
        trusted = list_registered_projects(conn, trusted_only=True)
        git_ctx = find_git_context(cwd)
        current_trusted = bool(git_ctx and is_project_trusted(conn, git_ctx[0]))
    finally:
        conn.close()

    global_existing = {k: v for k, v in existing.items() if k.startswith("mem:global:")}
    if _dir_needs_sync(cfg.memories_dir, global_existing):
        run_sync(cfg, scope="memory", warn=warn)
        return True

    for proj in trusted:
        root = str(proj.get("project_root") or "")
        mem_dir = Path(root) / ".rotless" / "memories"
        if not Path(root).exists():
            run_sync(cfg, scope="memory", warn=warn)
            return True
        if mem_dir.is_dir():
            proj_files = safe_iter_markdown(mem_dir, max_files=200, max_bytes=65536)
            latest = max((mt for _, mt in existing.values()), default=0.0)
            for pf in proj_files:
                try:
                    if pf.stat().st_mtime > latest + 1e-3:
                        run_sync(cfg, scope="memory", warn=warn)
                        return True
                except OSError:
                    continue

    if current_trusted and git_ctx is not None:
        mem_dir = git_ctx[0] / ".rotless" / "memories"
        if mem_dir.is_dir() and not any(k.startswith("mem:proj:") for k in existing):
            run_sync(cfg, scope="memory", warn=warn)
            return True
    return False
