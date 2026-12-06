"""Read-only anti-rot and security health linter for rotless memories and local permissions."""

from __future__ import annotations

import difflib
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import RotlessConfig
from .fs_atomic import atomic_write_text, file_lock, find_git_context, safe_iter_markdown, sha256_bytes
from .sources import load_memory_file
from .store import DEMOTED_STATUSES, connect_ro, connect_rw, is_project_trusted, upsert_document
from .text_utils import (
    format_frontmatter,
    has_invisible_unicode,
    is_stale,
    is_verification_stale,
    parse_frontmatter,
    strip_invisible_unicode,
    tokenize_for_fts,
)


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
                "origin": doc.origin,
                "project_root": doc.project_root,
                "repo_key": doc.repo_key,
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

        if status not in DEMOTED_STATUSES:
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


def _load_lint_row_map(cfg: RotlessConfig, local_only: bool, cwd: Path | None) -> dict[str, dict[str, Any]]:
    if local_only:
        return {str(r["doc_id"]): r for r in _collect_local_rows(cfg, cwd)}
    conn = connect_ro(cfg.db_path, busy_timeout_ms=2000)
    if conn is None:
        return {}
    try:
        rows = conn.execute(
            "SELECT doc_id, origin, project_root, repo_key, path FROM documents WHERE scope = 'memory'"
        ).fetchall()
        return {str(r["doc_id"]): dict(r) for r in rows}
    finally:
        conn.close()


def _plan_card_patches(
    cfg: RotlessConfig,
    before: dict[str, Any],
    row_map: dict[str, dict[str, Any]],
    now_iso: str,
) -> list[dict[str, Any]]:
    broken_ids = {str(item["doc_id"]) for item in before["broken_supersedes"]}
    unicode_ids = {str(item["doc_id"]) for item in before["invisible_unicode"]}
    status_ids = {
        str(item["doc_id"])
        for item in before["status_mismatches"]
        if str(item["doc_id"]) not in broken_ids
    }

    by_path: dict[str, dict[str, Any]] = {}
    for did in sorted(unicode_ids | status_ids):
        row = row_map.get(did)
        if not row:
            continue
        pstr = str(row.get("path") or "")
        if not pstr:
            continue
        entry = by_path.setdefault(pstr, {"doc_id": did, "row": row, "reasons": []})
        if did in unicode_ids:
            entry["reasons"].append("invisible_unicode")
        if did in status_ids:
            entry["reasons"].append("status_mismatch")

    patches: list[dict[str, Any]] = []
    for pstr, info in by_path.items():
        row = info["row"]
        fpath = Path(pstr)
        if fpath.is_symlink() or not fpath.is_file():
            continue
        origin = str(row.get("origin") or "global")
        proj_root = str(row.get("project_root") or "")
        allowed_root = Path(proj_root) if (origin == "project" and proj_root) else cfg.memories_dir
        if not allowed_root.exists() or allowed_root.is_symlink():
            continue
        if not fpath.resolve(strict=True).is_relative_to(allowed_root.resolve(strict=True)):
            continue

        raw_bytes = fpath.read_bytes()
        expected_sha = sha256_bytes(raw_bytes)
        old_text = raw_bytes.decode("utf-8", errors="replace")
        patched = old_text
        if "invisible_unicode" in info["reasons"]:
            patched = strip_invisible_unicode(patched)
        if "status_mismatch" in info["reasons"]:
            meta, body = parse_frontmatter(patched)
            meta["status"] = "superseded"
            meta["updated_at"] = now_iso
            patched = format_frontmatter(meta) + body
        if patched == old_text:
            continue
        diff = "".join(
            difflib.unified_diff(
                old_text.splitlines(keepends=True),
                patched.splitlines(keepends=True),
                fromfile=f"a/{fpath.name}",
                tofile=f"b/{fpath.name}",
            )
        )
        patches.append(
            {
                "kind": "file_patch",
                "doc_id": info["doc_id"],
                "path": str(fpath),
                "reasons": info["reasons"],
                "diff": diff,
                "_patched": patched,
                "_expected_sha": expected_sha,
                "_allowed_root": allowed_root,
                "_origin": origin,
                "_project_root": proj_root,
                "_repo_key": str(row.get("repo_key") or ""),
            }
        )
    return patches


def fix_lint_issues(
    cfg: RotlessConfig,
    *,
    local_only: bool = False,
    cwd: Path | None = None,
    apply: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Plan or apply deterministic lint fixes (permissions, invisible Unicode, valid status mismatches)."""
    ref_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    now_iso = ref_now.strftime("%Y-%m-%dT%H:%M:%SZ")
    before = run_lint(cfg, local_only=local_only, cwd=cwd, now=ref_now)
    row_map = _load_lint_row_map(cfg, local_only=local_only, cwd=cwd)

    perm_plans = [
        {
            "kind": "permission",
            "name": item["name"],
            "path": item["path"],
            "from_mode": item["mode"],
            "to_mode": item["expected"],
        }
        for item in ([] if local_only else before["insecure_permissions"])
    ]
    file_patches = _plan_card_patches(cfg, before, row_map, now_iso)
    public_fixes = [
        *perm_plans,
        *[
            {k: v for k, v in p.items() if not k.startswith("_")}
            for p in file_patches
        ],
    ]

    if not apply:
        remaining = {
            k: before[k]
            for k in ("stale_notes", "stale_verifications", "broken_supersedes")
            if before[k]
        }
        return {
            "applied": False,
            "fix_count": len(public_fixes),
            "fixes": public_fixes,
            "remaining_manual": remaining,
            "report": before,
        }

    with file_lock(cfg.sync_lock_path):
        for pitem in perm_plans:
            target = Path(pitem["path"])
            if target.exists() and not target.is_symlink():
                os.chmod(target, int(pitem["to_mode"], 8))

        reloaded: list[Any] = []
        for patch in file_patches:
            fpath = Path(patch["path"])
            atomic_write_text(
                fpath,
                patch["_patched"],
                expected_sha256=patch["_expected_sha"],
                allowed_root=patch["_allowed_root"],
            )
            doc = load_memory_file(
                fpath,
                cfg,
                origin=patch["_origin"],
                project_root=patch["_project_root"],
                repo_key=patch["_repo_key"],
            )
            if doc is not None:
                reloaded.append(doc)

        if reloaded and (not local_only or cfg.db_path.is_file()):
            conn = connect_rw(cfg.db_path)
            try:
                for doc in reloaded:
                    upsert_document(conn, doc)
                conn.commit()
            finally:
                conn.close()

    after = run_lint(cfg, local_only=local_only, cwd=cwd, now=ref_now)
    remaining_after = {
        k: after[k]
        for k in ("stale_notes", "stale_verifications", "broken_supersedes")
        if after[k]
    }
    return {
        "applied": True,
        "fix_count": len(public_fixes),
        "fixes": public_fixes,
        "remaining_manual": remaining_after,
        "report": after,
    }
