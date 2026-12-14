"""Read-only anti-rot and security health linter for rotless memories and local permissions."""

from __future__ import annotations

import difflib
import os
import re
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .anchors import check_anchor_full, normalize_anchors, normalize_priority
from .config import RotlessConfig
from .fs_atomic import (
    CASConflictError,
    atomic_write_text,
    check_confined_path,
    file_lock,
    find_git_context,
    resolve_project_memories_dir,
    safe_iter_markdown,
    sha256_bytes,
)
from .sources import load_memory_file
from .store import (
    DEMOTED_STATUSES,
    connect_ro,
    connect_rw,
    get_document_columns,
    get_efficacy_map,
    is_project_trusted,
    upsert_document,
)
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
                "source_session": doc.source_session,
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
    findings: list[dict[str, Any]] = []
    if cfg.memories_dir.is_symlink():
        findings.append(
            {
                "name": "memories_dir",
                "path": str(cfg.memories_dir),
                "mode": "symlink",
                "expected": "directory",
                "reason": "symlink_root",
            }
        )
    if os.name != "posix":
        return findings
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
    if cfg.memories_dir.exists() and not cfg.memories_dir.is_symlink():
        mode = stat.S_IMODE(cfg.memories_dir.stat().st_mode)
        if cfg.is_custom_memories_dir:
            # Custom decoupled memories_dir permits 0755 for Syncthing/Git; reject g+w, o+w, and special bits.
            if mode & ~0o755:
                findings.append(
                    {
                        "name": "memories_dir",
                        "path": str(cfg.memories_dir),
                        "mode": oct(mode),
                        "expected": oct(mode & 0o755),
                    }
                )
        elif mode & ~0o700:
            findings.append(
                {
                    "name": "memories_dir",
                    "path": str(cfg.memories_dir),
                    "mode": oct(mode),
                    "expected": oct(0o700),
                }
            )
    return findings


_LINT_SELECT_V1 = (
    "SELECT doc_id, card_id, origin, project_root, title, tags, source_session, source_ref, path, "
    "updated_at, status, superseded_by, stale_after, verified_at "
    "FROM documents WHERE scope = 'memory' ORDER BY updated_at DESC, doc_id ASC"
)
_LINT_SELECT_V2 = (
    "SELECT doc_id, card_id, origin, project_root, title, tags, source_session, source_ref, path, "
    "updated_at, status, superseded_by, stale_after, verified_at, anchors, priority "
    "FROM documents WHERE scope = 'memory' ORDER BY updated_at DESC, doc_id ASC"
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
    source_session: str,
    source_ref: str,
    invisible_unicode: list[dict[str, Any]],
    leaked_secrets: list[dict[str, Any]],
    workstation_paths: list[dict[str, Any]],
) -> tuple[list[str], list[str], str, str, str]:
    if not path_str:
        return tags, anchors, priority, source_session, source_ref
    fpath = Path(path_str)
    allowed_root = Path(proj_root) if (origin == "project" and proj_root) else cfg.memories_dir
    try:
        check_confined_path(fpath, allowed_root)
        if not fpath.is_file() or fpath.stat().st_size > _MAX_LINT_READ_BYTES:
            return tags, anchors, priority, source_session, source_ref
        raw_disk = fpath.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return tags, anchors, priority, source_session, source_ref
    if not raw_disk:
        return tags, anchors, priority, source_session, source_ref

    if has_invisible_unicode(raw_disk):
        invisible_unicode.append({"doc_id": doc_id, "title": safe_title, "path": path_str})
    disk_meta, _ = parse_frontmatter(raw_disk)
    if raw_disk.startswith("---") and disk_meta:
        anchors = normalize_anchors(disk_meta.get("anchors") or [])
        priority = normalize_priority(disk_meta.get("priority"))
        tags = normalize_tags(disk_meta.get("tags") or []) if "tags" in disk_meta else []
        source_session = str(disk_meta.get("source_session") or "").strip()
        source_ref = str(disk_meta.get("source_ref") or "").strip()
    if contains_secret(raw_disk):
        leaked_secrets.append({"doc_id": doc_id, "title": safe_title, "path": path_str})
    if origin == "project" and contains_local_abs_path(raw_disk):
        workstation_paths.append({"doc_id": doc_id, "title": safe_title, "path": path_str})
    return tags, anchors, priority, source_session, source_ref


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


def _classify_low_efficacy(
    eff: dict[str, Any] | None,
    min_injections: int,
) -> str:
    if eff is None:
        return ""
    injections = int(eff.get("injections") or 0)
    helped = int(eff.get("helped") or 0)
    hurt = int(eff.get("hurt") or 0)
    if hurt > helped:
        return "hurt_exceeds_helped"
    if injections >= min_injections and helped == 0:
        return "high_injection_no_helped"
    return ""


def run_lint(
    cfg: RotlessConfig,
    *,
    local_only: bool = False,
    cwd: Path | None = None,
    now: datetime | None = None,
    check_ungrounded: bool | None = None,
) -> dict[str, Any]:
    """Audit staleness, supersede integrity, Unicode/secret/path security, anchors, efficacy, and permissions."""
    ref_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    eff_check_ungrounded = cfg.lint.check_ungrounded if check_ungrounded is None else bool(check_ungrounded)
    rows = _load_lint_candidates(cfg, local_only, cwd)
    git_ctx = find_git_context(cwd)

    local_trusted = False
    efficacy_map: dict[str, dict[str, Any]] = {}
    conn = connect_ro(cfg.db_path, busy_timeout_ms=500)
    if conn is not None:
        try:
            efficacy_map = get_efficacy_map(conn)
            if git_ctx is not None:
                local_trusted = is_project_trusted(conn, git_ctx[0])
        finally:
            conn.close()

    all_ids = {str(r["doc_id"]) for r in rows} | {str(r["card_id"]) for r in rows if r.get("card_id")}
    stale_notes: list[dict[str, Any]] = []
    stale_verifications: list[dict[str, Any]] = []
    broken_supersedes: list[dict[str, Any]] = []
    status_mismatches: list[dict[str, Any]] = []
    invisible_unicode: list[dict[str, Any]] = []
    leaked_secrets: list[dict[str, Any]] = []
    workstation_paths: list[dict[str, Any]] = []
    drifted_anchors: list[dict[str, Any]] = []
    low_efficacy_warnings: list[dict[str, Any]] = []
    ungrounded_cards: list[dict[str, Any]] = []
    pinned_by_scope: dict[str, list[str]] = {}

    for row in rows:
        doc_id = str(row["doc_id"])
        card_id = str(row.get("card_id") or doc_id)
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

        tags, anchors, priority, source_session, source_ref = _audit_disk_card(
            cfg,
            doc_id=doc_id,
            safe_title=safe_title,
            origin=origin,
            proj_root=proj_root,
            path_str=path_str,
            tags=normalize_tags(row.get("tags") or []),
            anchors=normalize_anchors(row.get("anchors") or []),
            priority=normalize_priority(row.get("priority")),
            source_session=str(row.get("source_session") or "").strip(),
            source_ref=str(row.get("source_ref") or "").strip(),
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

        eff = efficacy_map.get(card_id)
        eff_reason = _classify_low_efficacy(eff, cfg.lint.min_efficacy_injections)
        if eff_reason and eff is not None:
            low_efficacy_warnings.append(
                {
                    "doc_id": doc_id,
                    "card_id": card_id,
                    "title": safe_title,
                    "path": path_str,
                    "reason": eff_reason,
                    "injections": int(eff.get("injections") or 0),
                    "helped": int(eff.get("helped") or 0),
                    "no_effect": int(eff.get("no_effect") or 0),
                    "hurt": int(eff.get("hurt") or 0),
                }
            )
        if eff_check_ungrounded and not source_session and not source_ref and not anchors:
            ungrounded_cards.append(
                {
                    "doc_id": doc_id,
                    "card_id": card_id,
                    "title": safe_title,
                    "path": path_str,
                    "reason": "missing_source_and_anchors",
                }
            )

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
        "low_efficacy_warnings": low_efficacy_warnings,
        "ungrounded_cards": ungrounded_cards,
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
        (
            "insecure_permissions",
            lambda it: (
                f"Refusing symlink directory on {it['name']}: {it['path']}"
                if it.get("reason") == "symlink_root"
                else f"Insecure permissions {it['mode']} (expected {it['expected']}) on {it['path']}"
            ),
        ),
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
    for lw in report.get("low_efficacy_warnings", []):
        file_arg = _rel_gh_file(str(lw.get("path") or ""), base_dir)
        props = (
            f"file={_escape_gh_prop(file_arg)},title=rotless:low_efficacy_warnings"
            if file_arg
            else "title=rotless:low_efficacy_warnings"
        )
        msg = redact_secrets(
            f"Low-efficacy card '{lw['title']}' ({lw['reason']}: "
            f"injections={lw['injections']}, helped={lw['helped']}, hurt={lw['hurt']})"
        )
        lines.append(f"::warning {props}::{_escape_gh_msg(msg)}")
    for ug in report.get("ungrounded_cards", []):
        file_arg = _rel_gh_file(str(ug.get("path") or ""), base_dir)
        props = (
            f"file={_escape_gh_prop(file_arg)},title=rotless:ungrounded_cards"
            if file_arg
            else "title=rotless:ungrounded_cards"
        )
        msg = redact_secrets(
            f"Ungrounded card '{ug['title']}' ({ug['doc_id']}): missing source_session, source_ref, and anchors"
        )
        lines.append(f"::warning {props}::{_escape_gh_msg(msg)}")
    return "\n".join(lines)


def fix_lint_issues(
    cfg: RotlessConfig,
    *,
    local_only: bool = False,
    cwd: Path | None = None,
    apply: bool = False,
    now: datetime | None = None,
    check_ungrounded: bool | None = None,
) -> dict[str, Any]:
    """Plan or apply deterministic lint fixes (permissions, invisible Unicode, valid status mismatches)."""
    ref_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    now_iso = ref_now.strftime("%Y-%m-%dT%H:%M:%SZ")
    before = run_lint(cfg, local_only=local_only, cwd=cwd, now=ref_now, check_ungrounded=check_ungrounded)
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
        if item.get("reason") != "symlink_root"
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

    after = run_lint(cfg, local_only=local_only, cwd=cwd, now=ref_now, check_ungrounded=check_ungrounded)
    remaining_after = {k: after[k] for k in _MANUAL_CATEGORIES if after[k]}
    return {
        "applied": True,
        "fix_count": len(public_fixes),
        "fixes": public_fixes,
        "remaining_manual": remaining_after,
        "report": after,
    }


def _build_interactive_queue(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Build ordered triage queue over stale, drifted_anchors, duplicate_candidates, and low_efficacy_warnings."""
    queue: list[dict[str, Any]] = []

    stale_by_id: dict[str, dict[str, Any]] = {}
    for item in report.get("stale_notes", []):
        did = str(item["doc_id"])
        stale_by_id[did] = {
            "category": "stale",
            "doc_id": did,
            "title": str(item.get("title") or did),
            "path": str(item.get("path") or ""),
            "stale_after": str(item.get("stale_after") or ""),
            "verified_at": "",
            "updated_at": "",
        }
    for item in report.get("stale_verifications", []):
        did = str(item["doc_id"])
        if did in stale_by_id:
            stale_by_id[did]["verified_at"] = str(item.get("verified_at") or "")
            stale_by_id[did]["updated_at"] = str(item.get("updated_at") or "")
        else:
            stale_by_id[did] = {
                "category": "stale",
                "doc_id": did,
                "title": str(item.get("title") or did),
                "path": str(item.get("path") or ""),
                "stale_after": "",
                "verified_at": str(item.get("verified_at") or ""),
                "updated_at": str(item.get("updated_at") or ""),
            }
    queue.extend(stale_by_id.values())

    drifted_by_id: dict[str, dict[str, Any]] = {}
    for item in report.get("drifted_anchors", []):
        did = str(item["doc_id"])
        entry = drifted_by_id.setdefault(
            did,
            {
                "category": "drifted_anchors",
                "doc_id": did,
                "title": str(item.get("title") or did),
                "path": str(item.get("path") or ""),
                "anchors": [],
            },
        )
        entry["anchors"].append({"anchor": str(item.get("anchor") or ""), "reason": str(item.get("reason") or "")})
    queue.extend(drifted_by_id.values())

    for dup in report.get("duplicate_candidates", []):
        queue.append(
            {
                "category": "duplicate_candidates",
                "doc_a": str(dup["doc_a"]),
                "title_a": str(dup.get("title_a") or dup["doc_a"]),
                "doc_b": str(dup["doc_b"]),
                "title_b": str(dup.get("title_b") or dup["doc_b"]),
                "similarity": dup.get("similarity", 0.0),
            }
        )

    for lw in report.get("low_efficacy_warnings", []):
        queue.append(
            {
                "category": "low_efficacy",
                "doc_id": str(lw["doc_id"]),
                "card_id": str(lw.get("card_id") or lw["doc_id"]),
                "title": str(lw.get("title") or lw["doc_id"]),
                "path": str(lw.get("path") or ""),
                "reason": str(lw.get("reason") or ""),
                "injections": int(lw.get("injections") or 0),
                "helped": int(lw.get("helped") or 0),
                "no_effect": int(lw.get("no_effect") or 0),
                "hurt": int(lw.get("hurt") or 0),
            }
        )
    return queue


_EXPIRED_STALE_MSG_RE = re.compile(r"expired stale_after '([^']+)'")


def _safe_prompt(read_input: Callable[[str], str], prompt: str) -> str | None:
    try:
        return read_input(prompt)
    except EOFError:
        return None


def _confirm_permanent_delete(
    doc_id: str,
    read_input: Callable[[str], str],
    emit: Callable[[str], None],
) -> tuple[bool, bool]:
    ans = _safe_prompt(read_input, f"Type 'y' to permanently delete {doc_id} [y/N]: ")
    if ans is None:
        return False, True
    if ans.strip().lower() != "y":
        emit("Delete cancelled.")
        return False, False
    return True, False


def _interactive_verify_with_stale_prompt(
    cfg: RotlessConfig,
    doc_id: str,
    *,
    stale_after: str,
    verdict: str | None,
    now: datetime | None,
    read_input: Callable[[str], str],
    emit: Callable[[str], None],
    _force_prompt: bool = False,
) -> tuple[bool, bool]:
    """Verify card via vault.verify_card, prompting for +90d extend or clear when stale_after is expired."""
    from .vault import verify_card

    ref_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if _force_prompt or (stale_after and is_stale(stale_after, now=ref_now)):
        stale_desc = f"'{stale_after}'" if stale_after else "an expired date"
        sub = _safe_prompt(
            read_input,
            f"Expired stale_after {stale_desc}: [e]xtend +90d / [c]lear stale / [k]cancel: ",
        )
        if sub is None:
            return False, True
        choice = sub.strip().lower()
        if choice == "e":
            res = verify_card(cfg, doc_id, extend_days=90, verdict=verdict, now=ref_now)
            emit(f"Verified {res['doc_id']} (stale_after={res['stale_after']}).")
            return True, False
        if choice == "c":
            res = verify_card(cfg, doc_id, clear_stale=True, verdict=verdict, now=ref_now)
            emit(f"Verified {res['doc_id']} (stale_after cleared).")
            return True, False
        emit("Verify cancelled.")
        return False, False

    try:
        res = verify_card(cfg, doc_id, verdict=verdict, now=ref_now)
        emit(f"Verified {res['doc_id']} at {res['verified_at']}.")
        return True, False
    except ValueError as exc:
        msg = str(exc)
        if "expired stale_after" in msg:
            m = _EXPIRED_STALE_MSG_RE.search(msg)
            extracted = m.group(1) if m else ""
            return _interactive_verify_with_stale_prompt(
                cfg,
                doc_id,
                stale_after=extracted,
                verdict=verdict,
                now=ref_now,
                read_input=read_input,
                emit=emit,
                _force_prompt=True,
            )
        raise


def _handle_single_card_item(
    cfg: RotlessConfig,
    item: dict[str, Any],
    *,
    idx: int,
    total: int,
    counts: dict[str, int],
    removed_ids: set[str],
    now: datetime | None,
    read_input: Callable[[str], str],
    emit: Callable[[str], None],
    editor_fn: Callable[[str], str | None] | None,
) -> bool:
    """Prompt and execute a single-card interactive triage action. Returns True to quit early."""
    from .vault import archive_card, delete_card, edit_card

    cat = item["category"]
    doc_id = item["doc_id"]
    title = item["title"]
    emit(f"\n[{idx}/{total}] ({cat}) {title} [{doc_id}]")
    if cat == "stale":
        if item["stale_after"]:
            emit(f"  stale_after: {item['stale_after']}")
        if item["verified_at"]:
            emit(f"  verified_at: {item['verified_at']} (updated_at: {item['updated_at']})")
        prompt = "Action: [v]erify [e]dit [a]rchive [d]elete [k]skip [q]uit: "
        allow_verify = True
        verdict = None
    elif cat == "drifted_anchors":
        for anc in item["anchors"]:
            emit(f"  drifted: {anc['anchor']} ({anc['reason']})")
        prompt = "Action: [e]dit [a]rchive [d]elete [k]skip [q]uit: "
        allow_verify = False
        verdict = None
    else:
        emit(
            f"  efficacy: {item['reason']} "
            f"(injections={item['injections']}, helped={item['helped']}, "
            f"no_effect={item['no_effect']}, hurt={item['hurt']})"
        )
        prompt = "Action: [v]erify(helped) [e]dit [a]rchive [d]elete [k]skip [q]uit: "
        allow_verify = True
        verdict = "helped"

    while True:
        raw_ans = _safe_prompt(read_input, prompt)
        if raw_ans is None:
            return True
        choice = raw_ans.strip().lower()
        if choice == "q":
            return True
        if choice in ("k", ""):
            counts["skipped"] += 1
            return False
        try:
            if choice == "v" and allow_verify:
                ok, quit_now = _interactive_verify_with_stale_prompt(
                    cfg,
                    doc_id,
                    stale_after=str(item.get("stale_after") or ""),
                    verdict=verdict,
                    now=now,
                    read_input=read_input,
                    emit=emit,
                )
                if quit_now:
                    return True
                if ok:
                    counts["verified"] += 1
                    return False
                continue
            if choice == "e":
                try:
                    res = edit_card(cfg, doc_id, interactive=True, editor_fn=editor_fn, now=now)
                except ValueError as exc:
                    emit(f"Error: {exc}")
                    continue
                if res.get("changed"):
                    counts["edited"] += 1
                    new_status = str(res.get("status") or "").strip().lower()
                    if not new_status:
                        edited_path = Path(str(res.get("path") or ""))
                        if edited_path.is_file():
                            edited_meta, _ = parse_frontmatter(
                                edited_path.read_text(encoding="utf-8", errors="replace")
                            )
                            new_status = str(edited_meta.get("status") or "stable").strip().lower()
                    if new_status in DEMOTED_STATUSES:
                        removed_ids.add(doc_id)
                    emit(f"Edited {doc_id}.")
                else:
                    counts["skipped"] += 1
                    emit(f"Unchanged {doc_id}.")
                return False
            if choice == "a":
                archive_card(cfg, doc_id)
                removed_ids.add(doc_id)
                counts["archived"] += 1
                emit(f"Archived {doc_id}.")
                return False
            if choice == "d":
                confirmed, eof = _confirm_permanent_delete(doc_id, read_input, emit)
                if eof:
                    return True
                if confirmed:
                    delete_card(cfg, doc_id)
                    removed_ids.add(doc_id)
                    counts["deleted"] += 1
                    emit(f"Deleted {doc_id}.")
                    return False
                continue
        except (LookupError, ValueError, OSError, CASConflictError) as exc:
            emit(f"Error: {exc}")
            counts["skipped"] += 1
            return False
        emit(f"Unknown option '{choice}'.")


def _handle_duplicate_item(
    cfg: RotlessConfig,
    item: dict[str, Any],
    *,
    idx: int,
    total: int,
    counts: dict[str, int],
    removed_ids: set[str],
    read_input: Callable[[str], str],
    emit: Callable[[str], None],
) -> bool:
    """Prompt and execute a duplicate-pair interactive triage action. Returns True to quit early."""
    from .vault import archive_card, delete_card, supersede_card

    doc_a, title_a = item["doc_a"], item["title_a"]
    doc_b, title_b = item["doc_b"], item["title_b"]
    emit(f"\n[{idx}/{total}] (duplicate_candidates, similarity={item['similarity']})")
    emit(f"  [1] {title_a} [{doc_a}]")
    emit(f"  [2] {title_b} [{doc_b}]")
    prompt = "Action: [1]supersede-1-by-2 [2]supersede-2-by-1 [a]rchive [d]elete [k]skip [q]uit: "

    while True:
        raw_ans = _safe_prompt(read_input, prompt)
        if raw_ans is None:
            return True
        choice = raw_ans.strip().lower()
        if choice == "q":
            return True
        if choice in ("k", ""):
            counts["skipped"] += 1
            return False
        try:
            if choice == "1":
                supersede_card(cfg, doc_a, by_id=doc_b, apply=True)
                removed_ids.add(doc_a)
                counts["superseded"] += 1
                emit(f"Superseded {doc_a} -> {doc_b}.")
                return False
            if choice == "2":
                supersede_card(cfg, doc_b, by_id=doc_a, apply=True)
                removed_ids.add(doc_b)
                counts["superseded"] += 1
                emit(f"Superseded {doc_b} -> {doc_a}.")
                return False
            if choice in ("a", "d"):
                verb = "Archive" if choice == "a" else "Delete"
                pick = _safe_prompt(read_input, f"{verb} which card? [1] {doc_a} / [2] {doc_b} / [c]ancel: ")
                if pick is None:
                    return True
                pick_clean = pick.strip().lower()
                if pick_clean not in ("1", "2"):
                    emit(f"{verb} cancelled.")
                    continue
                target_id = doc_a if pick_clean == "1" else doc_b
                if choice == "a":
                    archive_card(cfg, target_id)
                    removed_ids.add(target_id)
                    counts["archived"] += 1
                    emit(f"Archived {target_id}.")
                    return False
                confirmed, eof = _confirm_permanent_delete(target_id, read_input, emit)
                if eof:
                    return True
                if confirmed:
                    delete_card(cfg, target_id)
                    removed_ids.add(target_id)
                    counts["deleted"] += 1
                    emit(f"Deleted {target_id}.")
                    return False
                continue
        except (LookupError, ValueError, OSError, CASConflictError) as exc:
            emit(f"Error: {exc}")
            counts["skipped"] += 1
            return False
        emit(f"Unknown option '{choice}'.")


def _require_trusted_local_repo(cfg: RotlessConfig, cwd: Path | None) -> Path:
    git_ctx = find_git_context(cwd)
    if git_ctx is None:
        raise ValueError("--local requires running inside a git repository.")
    project_root = git_ctx[0]
    trusted = False
    conn = connect_ro(cfg.db_path, busy_timeout_ms=500)
    if conn is not None:
        try:
            trusted = is_project_trusted(conn, project_root)
        finally:
            conn.close()
    if not trusted:
        raise ValueError(
            "Cannot run 'rotless lint --local --interactive' on an untrusted repository; "
            "inspect .rotless/memories and run 'rotless trust' first."
        )
    return project_root


def run_interactive_lint(
    cfg: RotlessConfig,
    *,
    local_only: bool = False,
    cwd: Path | None = None,
    now: datetime | None = None,
    check_ungrounded: bool | None = None,
    no_sync: bool = False,
    warn: Callable[[str], None] | None = None,
    input_fn: Callable[[str], str] | None = None,
    output_fn: Callable[[str], None] | None = None,
    editor_fn: Callable[[str], str | None] | None = None,
) -> dict[str, Any]:
    """Run interactive CAS-protected triage over stale, drifted, duplicate, and low-efficacy lint items."""
    if input_fn is None and not sys.stdin.isatty():
        raise ValueError("--interactive requires an interactive TTY.")
    read_input = input_fn or input
    emit = output_fn or print

    if local_only:
        project_root = _require_trusted_local_repo(cfg, cwd)
        if not no_sync:
            from .sync import maybe_auto_sync

            maybe_auto_sync(cfg, scope="memory", cwd=project_root, warn=warn)

    report = run_lint(cfg, local_only=local_only, cwd=cwd, now=now, check_ungrounded=check_ungrounded)
    queue = _build_interactive_queue(report)
    counts = {
        "verified": 0,
        "edited": 0,
        "archived": 0,
        "superseded": 0,
        "deleted": 0,
        "skipped": 0,
    }
    removed_ids: set[str] = set()
    quit_early = False

    if not queue:
        emit("No interactive lint items to triage.")
    else:
        total = len(queue)
        for idx, item in enumerate(queue, 1):
            if item["category"] == "duplicate_candidates":
                if item["doc_a"] in removed_ids or item["doc_b"] in removed_ids:
                    continue
                quit_early = _handle_duplicate_item(
                    cfg,
                    item,
                    idx=idx,
                    total=total,
                    counts=counts,
                    removed_ids=removed_ids,
                    read_input=read_input,
                    emit=emit,
                )
            else:
                if item["doc_id"] in removed_ids:
                    continue
                quit_early = _handle_single_card_item(
                    cfg,
                    item,
                    idx=idx,
                    total=total,
                    counts=counts,
                    removed_ids=removed_ids,
                    now=now,
                    read_input=read_input,
                    emit=emit,
                    editor_fn=editor_fn,
                )
            if quit_early:
                break

    emit(
        f"Interactive lint summary: verified={counts['verified']}, edited={counts['edited']}, "
        f"archived={counts['archived']}, superseded={counts['superseded']}, "
        f"deleted={counts['deleted']}, skipped={counts['skipped']}"
    )
    return {
        "counts": counts,
        "queue_total": len(queue),
        "quit_early": quit_early,
    }
