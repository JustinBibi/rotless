"""Read-only anti-rot and security health linter for rotless memories and local permissions."""

from __future__ import annotations

import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import RotlessConfig
from .fs_atomic import find_git_context, safe_iter_markdown
from .sources import load_memory_file
from .store import DEMOTED_STATUSES, connect_ro, is_project_trusted
from .text_utils import has_invisible_unicode, is_stale, is_verification_stale, tokenize_for_fts


def _title_tokens(text: str) -> set[str]:
    return {tok for tok in tokenize_for_fts(text).split() if len(tok) >= 2 or not tok.isascii()}


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    union = len(a | b)
    return len(a & b) / union if union else 0.0


def _collect_local_rows(cfg: RotlessConfig, cwd: Path | None) -> list[dict[str, Any]]:
    git_ctx = find_git_context(cwd)
    if git_ctx is None:
        raise ValueError("--local requires running inside a git repository.")
    project_root, _, _ = git_ctx
    mem_dir = project_root / ".rotless" / "memories"
    rows: list[dict[str, Any]] = []
    for fpath in safe_iter_markdown(mem_dir, max_files=200, max_bytes=65536):
        doc = load_memory_file(fpath, cfg, origin="project", project_root=str(project_root.resolve()))
        if doc is None:
            continue
        rows.append(
            {
                "doc_id": doc.doc_id,
                "card_id": doc.card_id,
                "title": doc.title,
                "path": doc.path,
                "updated_at": doc.updated_at,
                "status": doc.status,
                "superseded_by": doc.superseded_by,
                "stale_after": doc.stale_after,
                "verified_at": doc.verified_at,
            }
        )
    return rows


def _check_permissions(cfg: RotlessConfig) -> list[dict[str, Any]]:
    if os.name != "posix":
        return []
    findings: list[dict[str, Any]] = []
    for label, path, max_mode in (
        ("data_dir", cfg.data_dir, 0o700),
        ("config_dir", cfg.config_path.parent, 0o700),
        ("db_path", cfg.db_path, 0o600),
        ("config_path", cfg.config_path, 0o600),
    ):
        if not path.exists() or path.is_symlink():
            continue
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & ~max_mode:
            findings.append(
                {
                    "name": label,
                    "path": str(path),
                    "mode": oct(mode),
                    "expected": oct(max_mode),
                }
            )
    return findings


def run_lint(
    cfg: RotlessConfig,
    *,
    local_only: bool = False,
    cwd: Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Audit staleness, supersede integrity, invisible Unicode, duplicates, and permissions."""
    ref_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)

    if local_only:
        rows = _collect_local_rows(cfg, cwd)
    else:
        conn = connect_ro(cfg.db_path, busy_timeout_ms=2000)
        if conn is None:
            rows = []
        else:
            try:
                db_rows = conn.execute(
                    "SELECT doc_id, card_id, title, path, updated_at, status, superseded_by, stale_after, verified_at "
                    "FROM documents WHERE scope = 'memory' ORDER BY updated_at DESC"
                ).fetchall()
                rows = [dict(r) for r in db_rows]
            finally:
                conn.close()

    all_ids = {str(r["doc_id"]) for r in rows} | {str(r["card_id"]) for r in rows if r.get("card_id")}
    stale_notes: list[dict[str, Any]] = []
    stale_verifications: list[dict[str, Any]] = []
    broken_supersedes: list[dict[str, Any]] = []
    status_mismatches: list[dict[str, Any]] = []
    invisible_unicode: list[dict[str, Any]] = []

    for row in rows:
        doc_id, title = str(row["doc_id"]), str(row["title"])
        status = str(row["status"] or "stable").lower()
        sup_by = str(row["superseded_by"] or "").strip()
        stale_after = str(row["stale_after"] or "").strip()
        verified_at = str(row["verified_at"] or "").strip()

        if is_stale(stale_after, now=ref_now):
            stale_notes.append({"doc_id": doc_id, "title": title, "stale_after": stale_after})
        if is_verification_stale(verified_at, row["updated_at"]):
            stale_verifications.append(
                {"doc_id": doc_id, "title": title, "verified_at": verified_at, "updated_at": row["updated_at"]}
            )
        if sup_by:
            if sup_by not in all_ids:
                broken_supersedes.append({"doc_id": doc_id, "title": title, "superseded_by": sup_by})
            if status not in ("superseded", "deprecated"):
                status_mismatches.append(
                    {"doc_id": doc_id, "title": title, "status": status, "superseded_by": sup_by}
                )
        fpath = Path(str(row.get("path") or ""))
        if fpath.is_file() and not fpath.is_symlink():
            try:
                raw_disk = fpath.read_text(encoding="utf-8", errors="replace")
                if has_invisible_unicode(raw_disk):
                    invisible_unicode.append({"doc_id": doc_id, "title": title, "path": str(fpath)})
            except OSError:
                pass

    active = [
        (str(r["doc_id"]), str(r["title"]), _title_tokens(str(r["title"])))
        for r in rows
        if str(r["status"] or "stable").lower() not in DEMOTED_STATUSES
    ]
    duplicates: list[dict[str, Any]] = []
    threshold = cfg.lint.duplicate_threshold
    for i in range(len(active)):
        id_a, title_a, tok_a = active[i]
        for j in range(i + 1, len(active)):
            id_b, title_b, tok_b = active[j]
            sim = _jaccard(tok_a, tok_b)
            if sim >= threshold:
                duplicates.append(
                    {"doc_a": id_a, "title_a": title_a, "doc_b": id_b, "title_b": title_b, "similarity": round(sim, 3)}
                )

    insecure_permissions = [] if local_only else _check_permissions(cfg)

    issue_count = (
        len(stale_notes)
        + len(stale_verifications)
        + len(broken_supersedes)
        + len(status_mismatches)
        + len(invisible_unicode)
        + len(insecure_permissions)
    )
    git_ctx = find_git_context(cwd)
    local_trusted = False
    if git_ctx is not None:
        conn = connect_ro(cfg.db_path, busy_timeout_ms=100)
        try:
            local_trusted = is_project_trusted(conn, git_ctx[0])
        finally:
            if conn is not None:
                conn.close()

    return {
        "total_memories": len(rows),
        "local_only": local_only,
        "local_trusted": local_trusted,
        "is_healthy": issue_count == 0,
        "issue_count": issue_count,
        "stale_notes": stale_notes,
        "stale_verifications": stale_verifications,
        "broken_supersedes": broken_supersedes,
        "status_mismatches": status_mismatches,
        "invisible_unicode": invisible_unicode,
        "insecure_permissions": insecure_permissions,
        "duplicate_candidates": duplicates,
    }
