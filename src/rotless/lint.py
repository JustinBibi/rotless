"""Read-only anti-rot and security health linter for rotless memories and local permissions."""

from __future__ import annotations

import difflib
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .anchors import check_anchor_full, normalize_anchors, normalize_priority
from .config import RotlessConfig
from .fs_atomic import (
    atomic_write_text,
    check_confined_path,
    file_lock,
    find_git_context,
    resolve_project_memories_dir,
    safe_iter_markdown,
    sha256_bytes,
)
from .sources import load_memory_file
from .store import DEMOTED_STATUSES, connect_ro, connect_rw, get_document_columns, is_project_trusted, upsert_document
from .text_utils import (
    contains_local_abs_path,
    contains_secret,
    format_frontmatter,
    has_invisible_unicode,
    is_stale,
    is_verification_stale,
    normalize_tags,
    parse_frontmatter,
    parse_json_str_list,
    redact_secrets,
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
    mem_dir = resolve_project_memories_dir(project_root)
    if mem_dir is None:
        return []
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
                "tags": doc.tags,
                "source_ref": doc.source_ref,
                "path": doc.path,
                "updated_at": doc.updated_at,
                "status": doc.status,
                "superseded_by": doc.superseded_by,
                "stale_after": doc.stale_after,
                "verified_at": doc.verified_at,
                "anchors": doc.anchors,
                "priority": doc.priority,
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


_LINT_SELECT_V1 = (
    "SELECT doc_id, card_id, origin, project_root, title, tags, source_ref, path, "
    "updated_at, status, superseded_by, stale_after, verified_at "
    "FROM documents WHERE scope = 'memory' ORDER BY updated_at DESC"
)
_LINT_SELECT_V2 = (
    "SELECT doc_id, card_id, origin, project_root, title, tags, source_ref, path, "
    "updated_at, status, superseded_by, stale_after, verified_at, anchors, priority "
    "FROM documents WHERE scope = 'memory' ORDER BY updated_at DESC"
)


def _load_lint_candidates(cfg: RotlessConfig, local_only: bool, cwd: Path | None) -> list[dict[str, Any]]:
    if local_only:
        return _collect_local_rows(cfg, cwd)
    conn = connect_ro(cfg.db_path, busy_timeout_ms=2000)
    if conn is None:
        return []
    try:
        cols = get_document_columns(conn)
        sql = _LINT_SELECT_V2 if {"anchors", "priority"}.issubset(cols) else _LINT_SELECT_V1
        db_rows = conn.execute(sql).fetchall()
        out: list[dict[str, Any]] = []
        for r in db_rows:
            d = dict(r)
            d["tags"] = parse_json_str_list(d.get("tags"))
            d["anchors"] = normalize_anchors(parse_json_str_list(d.get("anchors")))
            d["priority"] = normalize_priority(d.get("priority"))
            out.append(d)
        return out
    finally:
        conn.close()


def _resolve_anchor_repo_root(
    row: dict[str, Any],
    tags: list[str],
    git_ctx: tuple[Path, Path, str] | None,
) -> Path | None:
    origin = str(row.get("origin") or "global")
    proj_root = str(row.get("project_root") or "")
    if origin == "project" and proj_root:
        return Path(proj_root)
    if git_ctx is not None:
        proj_tag = f"project:{git_ctx[2]}".lower()
        if proj_tag in {t.lower() for t in tags}:
            return git_ctx[0]
    return None


_MAX_LINT_READ_BYTES = 262144


def _pinned_scope_label(origin: str, proj_root: str, tags: list[str]) -> str:
    if origin == "project" and proj_root:
        return f"project:{proj_root}"
    for tag in tags:
        if tag.lower().startswith("project:"):
            return tag.lower()
    return "global"


def _audit_disk_card(
    cfg: RotlessConfig,
    *,
    doc_id: str,
    safe_title: str,
    origin: str,
    proj_root: str,
    path_str: str,
    tags: list[str],
    anchors: list[str],
    priority: str,
    invisible_unicode: list[dict[str, Any]],
    leaked_secrets: list[dict[str, Any]],
    workstation_paths: list[dict[str, Any]],
) -> tuple[list[str], list[str], str]:
    if not path_str:
        return tags, anchors, priority
    fpath = Path(path_str)
    allowed_root = Path(proj_root) if (origin == "project" and proj_root) else cfg.memories_dir
    try:
        check_confined_path(fpath, allowed_root)
        if not fpath.is_file() or fpath.stat().st_size > _MAX_LINT_READ_BYTES:
            return tags, anchors, priority
        raw_disk = fpath.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return tags, anchors, priority
    if not raw_disk:
        return tags, anchors, priority

    if has_invisible_unicode(raw_disk):
        invisible_unicode.append({"doc_id": doc_id, "title": safe_title, "path": path_str})
    disk_meta, _ = parse_frontmatter(raw_disk)
    if "anchors" in disk_meta:
        anchors = normalize_anchors(disk_meta.get("anchors"))
    if "priority" in disk_meta:
        priority = normalize_priority(disk_meta.get("priority"))
    if "tags" in disk_meta:
        tags = normalize_tags(disk_meta.get("tags"))
    if contains_secret(raw_disk):
        leaked_secrets.append({"doc_id": doc_id, "title": safe_title, "path": path_str})
    if origin == "project" and contains_local_abs_path(raw_disk):
        workstation_paths.append({"doc_id": doc_id, "title": safe_title, "path": path_str})
    return tags, anchors, priority


def _find_duplicate_titles(rows: list[dict[str, Any]], threshold: float) -> list[dict[str, Any]]:
    active = [
        (
            str(r["doc_id"]),
            redact_secrets(strip_invisible_unicode(str(r["title"]))).strip() or str(r["title"]),
            _title_tokens(str(r["title"])),
        )
        for r in rows
        if str(r["status"] or "stable").lower() not in DEMOTED_STATUSES
    ]
    duplicates: list[dict[str, Any]] = []
    for i in range(len(active)):
        id_a, title_a, tok_a = active[i]
        for j in range(i + 1, len(active)):
            id_b, title_b, tok_b = active[j]
            sim = _jaccard(tok_a, tok_b)
            if sim >= threshold:
                duplicates.append(
                    {"doc_a": id_a, "title_a": title_a, "doc_b": id_b, "title_b": title_b, "similarity": round(sim, 3)}
                )
    return duplicates


def run_lint(
    cfg: RotlessConfig,
    *,
    local_only: bool = False,
    cwd: Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Audit staleness, supersede integrity, Unicode/secret/path security, anchors, and permissions."""
    ref_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    rows = _load_lint_candidates(cfg, local_only, cwd)
    git_ctx = find_git_context(cwd)

    all_ids = {str(r["doc_id"]) for r in rows} | {str(r["card_id"]) for r in rows if r.get("card_id")}
    stale_notes: list[dict[str, Any]] = []
    stale_verifications: list[dict[str, Any]] = []
    broken_supersedes: list[dict[str, Any]] = []
    status_mismatches: list[dict[str, Any]] = []
    invisible_unicode: list[dict[str, Any]] = []
    leaked_secrets: list[dict[str, Any]] = []
    workstation_paths: list[dict[str, Any]] = []
    drifted_anchors: list[dict[str, Any]] = []
    pinned_by_scope: dict[str, list[str]] = {}

    for row in rows:
        doc_id = str(row["doc_id"])
        safe_title = redact_secrets(strip_invisible_unicode(str(row["title"]))).strip() or doc_id
        origin = str(row.get("origin") or "global")
        proj_root = str(row.get("project_root") or "")
        path_str = str(row.get("path") or "").strip()
        status = str(row["status"] or "stable").lower()
        sup_by = str(row["superseded_by"] or "").strip()
        stale_after = str(row["stale_after"] or "").strip()
        verified_at = str(row["verified_at"] or "").strip()

        if sup_by:
            if sup_by not in all_ids:
                broken_supersedes.append({"doc_id": doc_id, "title": safe_title, "superseded_by": sup_by, "path": path_str})
            if status not in ("superseded", "deprecated"):
                status_mismatches.append(
                    {"doc_id": doc_id, "title": safe_title, "status": status, "superseded_by": sup_by, "path": path_str}
                )

        tags, anchors, priority = _audit_disk_card(
            cfg,
            doc_id=doc_id,
            safe_title=safe_title,
            origin=origin,
            proj_root=proj_root,
            path_str=path_str,
            tags=normalize_tags(row.get("tags") or []),
            anchors=normalize_anchors(row.get("anchors") or []),
            priority=normalize_priority(row.get("priority")),
            invisible_unicode=invisible_unicode,
            leaked_secrets=leaked_secrets,
            workstation_paths=workstation_paths,
        )

        if status in DEMOTED_STATUSES:
            continue
        if is_stale(stale_after, now=ref_now):
            stale_notes.append({"doc_id": doc_id, "title": safe_title, "stale_after": stale_after, "path": path_str})
        if is_verification_stale(verified_at, row["updated_at"]):
            stale_verifications.append(
                {
                    "doc_id": doc_id,
                    "title": safe_title,
                    "verified_at": verified_at,
                    "updated_at": row["updated_at"],
                    "path": path_str,
                }
            )
        if anchors:
            repo_root = _resolve_anchor_repo_root(row, tags, git_ctx)
            if repo_root is not None:
                for anc in anchors:
                    ok, reason = check_anchor_full(anc, repo_root)
                    if not ok:
                        drifted_anchors.append(
                            {"doc_id": doc_id, "title": safe_title, "path": path_str, "anchor": anc, "reason": reason}
                        )
        if priority == "pinned" and not is_stale(stale_after, now=ref_now):
            pinned_by_scope.setdefault(_pinned_scope_label(origin, proj_root, tags), []).append(doc_id)

    pinned_warnings = [
        {"scope": scope_label, "count": len(doc_ids), "limit": cfg.lint.max_pinned_warning, "doc_ids": doc_ids}
        for scope_label, doc_ids in pinned_by_scope.items()
        if len(doc_ids) > cfg.lint.max_pinned_warning
    ]
    duplicates = _find_duplicate_titles(rows, cfg.lint.duplicate_threshold)

    insecure_permissions = [] if local_only else _check_permissions(cfg)

    issue_count = (
        len(stale_notes)
        + len(stale_verifications)
        + len(broken_supersedes)
        + len(status_mismatches)
        + len(invisible_unicode)
        + len(insecure_permissions)
        + len(leaked_secrets)
        + len(workstation_paths)
        + len(drifted_anchors)
    )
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
        "leaked_secrets": leaked_secrets,
        "workstation_paths": workstation_paths,
        "drifted_anchors": drifted_anchors,
        "duplicate_candidates": duplicates,
        "pinned_warnings": pinned_warnings,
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


_MANUAL_CATEGORIES = (
    "stale_notes",
    "stale_verifications",
    "broken_supersedes",
    "leaked_secrets",
    "workstation_paths",
    "drifted_anchors",
)


def _escape_gh_msg(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_gh_prop(text: str) -> str:
    return _escape_gh_msg(text).replace(":", "%3A").replace(",", "%2C")


def _rel_gh_file(path_str: str, base_dir: Path | None) -> str:
    if not path_str:
        return ""
    if base_dir is not None:
        try:
            rel = Path(path_str).resolve().relative_to(base_dir.resolve())
            return rel.as_posix()
        except (OSError, ValueError):
            pass
    return path_str


def format_lint_github(report: dict[str, Any], cwd: Path | None = None) -> str:
    """Format lint findings as GitHub Actions ::error and ::warning annotations."""
    git_ctx = find_git_context(cwd)
    base_dir = git_ctx[0] if git_ctx is not None else (cwd or Path.cwd())
    lines: list[str] = []

    error_specs = (
        ("leaked_secrets", lambda it: f"Unredacted secret detected in card '{it['title']}' ({it['doc_id']})"),
        ("workstation_paths", lambda it: f"Workstation-specific path detected in project card '{it['title']}' ({it['doc_id']})"),
        ("drifted_anchors", lambda it: f"Drifted code anchor '{it['anchor']}' ({it['reason']}) in '{it['title']}'"),
        ("invisible_unicode", lambda it: f"Invisible/BiDi Unicode detected in '{it['title']}' ({it['doc_id']})"),
        ("broken_supersedes", lambda it: f"Broken superseded_by '{it['superseded_by']}' on '{it['title']}'"),
        ("status_mismatches", lambda it: f"Status '{it['status']}' mismatches superseded_by '{it['superseded_by']}'"),
        ("stale_notes", lambda it: f"Card '{it['title']}' expired on stale_after={it['stale_after']}"),
        ("stale_verifications", lambda it: f"Card '{it['title']}' edited after last verification"),
        ("insecure_permissions", lambda it: f"Insecure permissions {it['mode']} (expected {it['expected']}) on {it['path']}"),
    )
    for key, msg_fn in error_specs:
        for item in report.get(key, []):
            file_arg = _rel_gh_file(str(item.get("path") or ""), base_dir)
            props = f"file={_escape_gh_prop(file_arg)},title=rotless:{key}" if file_arg else f"title=rotless:{key}"
            msg = redact_secrets(strip_invisible_unicode(msg_fn(item)))
            lines.append(f"::error {props}::{_escape_gh_msg(msg)}")

    for dup in report.get("duplicate_candidates", []):
        msg = redact_secrets(
            f"Potential duplicate cards ({dup['similarity']}): '{dup['title_a']}' vs '{dup['title_b']}'"
        )
        lines.append(f"::warning title=rotless:duplicate_candidates::{_escape_gh_msg(msg)}")
    for pw in report.get("pinned_warnings", []):
        msg = f"Scope '{pw['scope']}' has {pw['count']} active pinned cards (recommended <= {pw['limit']})"
        lines.append(f"::warning title=rotless:pinned_warnings::{_escape_gh_msg(msg)}")
    return "\n".join(lines)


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
        remaining = {k: before[k] for k in _MANUAL_CATEGORIES if before[k]}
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
    remaining_after = {k: after[k] for k in _MANUAL_CATEGORIES if after[k]}
    return {
        "applied": True,
        "fix_count": len(public_fixes),
        "fixes": public_fixes,
        "remaining_manual": remaining_after,
        "report": after,
    }
