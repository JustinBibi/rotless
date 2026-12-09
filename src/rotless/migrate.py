"""Bidirectional static-rule migration (rotless import and rotless export)."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .anchors import normalize_anchors, normalize_priority, validate_priority
from .config import RotlessConfig
from .fs_atomic import (
    atomic_write_text,
    check_confined_path,
    find_git_context,
    resolve_project_memories_dir,
    safe_iter_markdown,
    sha256_bytes,
    sha256_text,
)
from .sources import load_memory_file
from .store import DEMOTED_STATUSES, connect_ro, find_similar_memories, get_document_columns, is_project_trusted
from .text_utils import (
    contains_local_abs_path,
    contains_secret,
    is_stale,
    is_verification_stale,
    normalize_aliases,
    normalize_tags,
    parse_frontmatter,
    parse_json_str_list,
    redact_secrets,
    stitch_overlapping_chunks,
    strip_invisible_unicode,
)
from .vault import DuplicateCardError, add_card, assert_project_card_safe

EXPORT_BEGIN_MARKER = "<!-- rotless:begin -->"
EXPORT_END_MARKER = "<!-- rotless:end -->"
MAX_IMPORT_BYTES = 512 * 1024

_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*#*$")
_FENCE_OPEN_RE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")
_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
_HRULE_RE = re.compile(r"^\s*(?:[-*_]\s*){3,}$", re.MULTILINE)
_EXPORT_MARKER_PREFIX_RE = re.compile(r"<!--\s*rotless:", re.IGNORECASE)

_EXPORT_FORMATS = ("agents-md", "claude-md", "markdown")
_PRIORITY_WEIGHTS = {"pinned": 1000.0, "high": 200.0, "normal": 0.0, "low": -50.0}
_TYPE_WEIGHTS = {"pitfall": 25.0, "decision": 20.0, "architecture": 15.0, "rule": 15.0}


def _update_fence_state(line: str, fence: tuple[str, int] | None) -> tuple[str, int] | None:
    stripped = line.lstrip()
    if fence is None:
        m = _FENCE_OPEN_RE.match(line)
        if m:
            tok = m.group(1)
            # Backtick info strings cannot contain backticks (inline code spans).
            if tok[0] == "`" and "`" in m.group(2):
                return None
            return tok[0], len(tok)
        return None
    ch, open_len = fence
    if stripped.startswith(ch * open_len) and stripped.strip() == ch * len(stripped.strip()):
        return None
    return fence


def _close_open_fence(text: str) -> str:
    """Close any unclosed Markdown code fence so downstream marker scanning stays balanced."""
    fence: tuple[str, int] | None = None
    for line in text.splitlines():
        fence = _update_fence_state(line, fence)
    if fence is None:
        return text
    ch, open_len = fence
    suffix = f"{ch * open_len}\n"
    if text and not text.endswith("\n"):
        return text + "\n" + suffix
    return text + suffix


def _sanitize_export_text(text: str) -> str:
    """Neutralize rotless export markers inside card content to preserve round-trip immunity."""
    normalized = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    return _EXPORT_MARKER_PREFIX_RE.sub("<!-- rotless-escaped:", normalized)


def strip_export_blocks(text: str) -> str:
    """Remove non-code-fenced <!-- rotless:begin -->...<!-- rotless:end --> spans."""
    out: list[str] = []
    fence: tuple[str, int] | None = None
    in_export = False
    for line in (text or "").splitlines(keepends=True):
        fence = _update_fence_state(line, fence)
        s = line.strip()
        if not in_export:
            if fence is None and s == EXPORT_BEGIN_MARKER:
                in_export = True
                continue
            out.append(line)
        elif fence is None and s == EXPORT_END_MARKER:
            in_export = False
    if in_export:
        raise ValueError(f"Unclosed {EXPORT_BEGIN_MARKER} block without matching {EXPORT_END_MARKER}.")
    return "".join(out)


def _find_export_markers(text: str) -> tuple[list[int], list[int]]:
    begins: list[int] = []
    ends: list[int] = []
    fence: tuple[str, int] | None = None
    for idx, line in enumerate((text or "").splitlines()):
        fence = _update_fence_state(line, fence)
        if fence is not None:
            continue
        s = line.strip()
        if s == EXPORT_BEGIN_MARKER:
            begins.append(idx)
        elif s == EXPORT_END_MARKER:
            ends.append(idx)
    return begins, ends


def _is_empty_or_boilerplate(body: str) -> bool:
    cleaned = _HTML_COMMENT_RE.sub("", body or "")
    cleaned = _HRULE_RE.sub("", cleaned)
    return not cleaned.strip()


def split_markdown_sections(
    raw: str,
    *,
    fallback_title: str,
    split_level: int = 2,
) -> list[dict[str, Any]]:
    """Deterministically split Markdown into card sections, ignoring code-fenced '#' lines."""
    if split_level not in (2, 3):
        raise ValueError("--split-level must be 2 or 3.")
    meta, body = parse_frontmatter(raw)
    fm_title = str(meta.get("title") or meta.get("description") or "").strip()
    stripped_body = strip_export_blocks(body)

    lines = stripped_body.splitlines()
    fence: tuple[str, int] | None = None
    h1_title = ""
    preamble_lines: list[str] = []
    sections: list[tuple[str, list[str]]] = []
    current_title: str | None = None
    current_lines: list[str] = []

    for line in lines:
        prev_fence = fence
        fence = _update_fence_state(line, fence)
        if prev_fence is None and fence is None:
            m = _HEADING_RE.match(line)
            if m:
                level = len(m.group(1))
                heading_text = m.group(2).strip()
                if level == 1 and current_title is None and not h1_title:
                    h1_title = heading_text
                    continue
                if 2 <= level <= split_level:
                    if current_title is not None:
                        sections.append((current_title, current_lines))
                    current_title = heading_text or fallback_title
                    current_lines = []
                    continue
        if current_title is None:
            preamble_lines.append(line)
        else:
            current_lines.append(line)

    if current_title is not None:
        sections.append((current_title, current_lines))

    root_title = h1_title or fm_title or fallback_title
    out: list[dict[str, Any]] = []
    if not sections:
        full_body = "\n".join(preamble_lines).strip()
        out.append(
            {
                "title": root_title[:80],
                "body": full_body,
                "char_count": len(full_body),
                "is_empty": _is_empty_or_boilerplate(full_body),
            }
        )
        return out

    preamble_body = "\n".join(preamble_lines).strip()
    non_ws_len = len("".join(preamble_body.split()))
    if non_ws_len >= 20 and not _is_empty_or_boilerplate(preamble_body):
        out.append(
            {
                "title": root_title[:80],
                "body": preamble_body,
                "char_count": len(preamble_body),
                "is_empty": False,
            }
        )
    for sec_title, sec_lines in sections:
        sec_body = "\n".join(sec_lines).strip()
        out.append(
            {
                "title": sec_title[:80],
                "body": sec_body,
                "char_count": len(sec_body),
                "is_empty": _is_empty_or_boilerplate(sec_body),
            }
        )
    return out


def _plan_import_items(
    cfg: RotlessConfig,
    sections: list[dict[str, Any]],
    *,
    target_local: bool,
    project_root: Path | None,
    tags_list: list[str],
    card_type: str,
    source_ref: str,
    force: bool,
    allow_redacted: bool,
) -> list[dict[str, Any]]:
    ro_conn = connect_ro(cfg.db_path, busy_timeout_ms=1000)
    planned_titles: set[str] = set()
    items: list[dict[str, Any]] = []
    try:
        for sec in sections:
            title = str(sec["title"])
            body = str(sec["body"])
            base_item: dict[str, Any] = {
                "title": title,
                "char_count": sec["char_count"],
                "origin": "project" if target_local else "global",
                "_body": body,
            }
            if sec["is_empty"]:
                items.append({**base_item, "action": "skip_empty", "reason": "empty or boilerplate-only section"})
                continue

            if target_local and not allow_redacted:
                try:
                    assert_project_card_safe(
                        {
                            "title": title,
                            "tags": tags_list or ["memory"],
                            "type": card_type,
                            "source_ref": source_ref,
                        },
                        body,
                        project_root,
                        action="import --local",
                    )
                except ValueError as exc:
                    items.append({**base_item, "action": "blocked_unsafe", "reason": str(exc)})
                    continue

            norm_title = " ".join(title.lower().split())
            is_batch_dup = norm_title in planned_titles
            is_db_dup = False
            dup_reason = ""
            if not force and not is_batch_dup and ro_conn is not None:
                dup = find_similar_memories(ro_conn, title, body)
                if dup["create_safety"] in ("exists", "probable"):
                    is_db_dup = True
                    top = dup["matches"][0]
                    dup_reason = f"similar active card {top['doc_id']} ({top['reason']})"
            if not force and (is_batch_dup or is_db_dup):
                items.append(
                    {
                        **base_item,
                        "action": "skip_duplicate",
                        "reason": "duplicate section title in import file" if is_batch_dup else dup_reason,
                    }
                )
                continue

            planned_titles.add(norm_title)
            items.append({**base_item, "action": "create", "reason": "ready"})
    finally:
        if ro_conn is not None:
            ro_conn.close()
    return items


def run_import(
    cfg: RotlessConfig,
    file_path: str | Path,
    *,
    split_level: int = 2,
    local: bool = False,
    global_vault: bool = False,
    tags: list[str] | str = "",
    card_type: str = "rule",
    priority: str = "normal",
    verified: bool = False,
    force: bool = False,
    allow_redacted: bool = False,
    apply: bool = False,
    cwd: Path | None = None,
) -> dict[str, Any]:
    """Plan or apply static-rule Markdown import into structured rotless memory cards."""
    if local and global_vault:
        raise ValueError("Specify at most one of --local or --global.")
    if split_level not in (2, 3):
        raise ValueError("--split-level must be 2 or 3.")
    clean_priority = validate_priority(priority)

    fpath = Path(file_path).expanduser()
    if not fpath.is_absolute() and cwd is not None:
        fpath = cwd / fpath
    if fpath.is_symlink():
        raise OSError(f"Refusing symlink input file: {fpath}")
    if not fpath.is_file():
        raise ValueError(f"Import source file not found: {fpath}")
    if fpath.stat().st_size > MAX_IMPORT_BYTES:
        raise ValueError(f"Import file exceeds {MAX_IMPORT_BYTES // 1024} KB safety limit: {fpath}")

    git_ctx = find_git_context(cwd)
    if local and git_ctx is None:
        raise ValueError("--local requires running inside a git repository.")

    notice = ""
    if local:
        target_local = True
    elif global_vault:
        target_local = False
    elif git_ctx is not None:
        target_local = True
    else:
        target_local = False
        notice = "Outside a git repository; defaulting import target to global vault."

    project_root = git_ctx[0] if git_ctx is not None else None
    source_ref = fpath.name
    if project_root is not None:
        try:
            source_ref = fpath.resolve().relative_to(project_root.resolve()).as_posix()
        except (OSError, ValueError):
            source_ref = fpath.name

    raw_text = fpath.read_text(encoding="utf-8")
    sections = split_markdown_sections(raw_text, fallback_title=fpath.stem, split_level=split_level)
    tag_list = normalize_tags(tags)
    planned = _plan_import_items(
        cfg,
        sections,
        target_local=target_local,
        project_root=project_root,
        tags_list=tag_list,
        card_type=card_type,
        source_ref=source_ref,
        force=force,
        allow_redacted=allow_redacted,
    )

    created_cards: list[dict[str, Any]] = []
    if apply:
        for item in planned:
            if item["action"] != "create":
                continue
            try:
                added = add_card(
                    cfg,
                    item["_body"],
                    tags=tag_list,
                    title=item["title"],
                    card_type=card_type,
                    priority=clean_priority,
                    local=target_local,
                    cwd=cwd,
                    verified=verified,
                    source_ref=source_ref,
                    force=force,
                    allow_redacted=allow_redacted,
                )
                item["doc_id"] = added["id"]
                item["path"] = added["path"]
                created_cards.append(added)
            except DuplicateCardError as exc:
                item["action"] = "skip_duplicate"
                item["reason"] = str(exc)

    public_items = [{k: v for k, v in it.items() if k != "_body"} for it in planned]
    counts = {
        "create": sum(1 for it in public_items if it["action"] == "create"),
        "skip_duplicate": sum(1 for it in public_items if it["action"] == "skip_duplicate"),
        "blocked_unsafe": sum(1 for it in public_items if it["action"] == "blocked_unsafe"),
        "skip_empty": sum(1 for it in public_items if it["action"] == "skip_empty"),
    }
    return {
        "applied": apply,
        "source_file": str(fpath),
        "source_ref": source_ref,
        "target_origin": "project" if target_local else "global",
        "notice": notice,
        "counts": counts,
        "items": public_items,
        "created": created_cards,
    }


def _is_export_card_safe(card: dict[str, Any], raw_disk: str = "") -> bool:
    if raw_disk:
        clean_raw = strip_invisible_unicode(raw_disk)
        if (
            contains_secret(raw_disk)
            or contains_local_abs_path(raw_disk)
            or contains_secret(clean_raw)
            or contains_local_abs_path(clean_raw)
        ):
            return False
    texts = [
        str(card.get("title") or ""),
        str(card.get("body") or ""),
        *(str(x) for x in (card.get("tags") or [])),
        *(str(x) for x in (card.get("anchors") or [])),
        *(str(x) for x in (card.get("aliases") or [])),
    ]
    for txt in texts:
        clean_txt = strip_invisible_unicode(txt)
        if (
            contains_secret(txt)
            or contains_local_abs_path(txt)
            or contains_secret(clean_txt)
            or contains_local_abs_path(clean_txt)
        ):
            return False
    return True


def _export_score(card: dict[str, Any]) -> tuple[float, str]:
    score = _PRIORITY_WEIGHTS.get(normalize_priority(card.get("priority")), 0.0)
    tier = str(card.get("origin_tier") or "global-fallback")
    if tier == "project-repo":
        score += 40.0
    elif tier == "global-project":
        score += 20.0
    score += _TYPE_WEIGHTS.get(str(card.get("card_type") or "").lower(), 0.0)
    return score, str(card.get("updated_at") or "")


def _collect_export_cards(
    cfg: RotlessConfig,
    *,
    project_root: Path | None,
    repo_key: str,
    repo_name: str,
    verified_only: bool,
    include_global: bool,
    now: datetime,
) -> tuple[list[dict[str, Any]], int, str]:
    candidates: list[dict[str, Any]] = []
    skipped_unsafe = 0
    untrusted_notice = ""

    conn = connect_ro(cfg.db_path, busy_timeout_ms=1000)
    try:
        if project_root is not None:
            mem_dir = resolve_project_memories_dir(project_root)
            if mem_dir is not None:
                proj_files = safe_iter_markdown(mem_dir, max_files=200, max_bytes=65536)
                if proj_files and not is_project_trusted(conn, project_root):
                    untrusted_notice = (
                        f"[rotless] Warning: exporting from untrusted repository overlay ({mem_dir})."
                    )
                for fpath in proj_files:
                    try:
                        raw_disk = fpath.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        continue
                    doc = load_memory_file(
                        fpath,
                        cfg,
                        origin="project",
                        project_root=str(project_root.resolve()),
                        repo_key=repo_key,
                    )
                    if doc is None or doc.status.lower() in DEMOTED_STATUSES or is_stale(doc.stale_after, now=now):
                        continue
                    if verified_only and (
                        not doc.verified_at or is_verification_stale(doc.verified_at, doc.updated_at)
                    ):
                        continue
                    _, raw_body = parse_frontmatter(raw_disk)
                    clean_body = redact_secrets(strip_invisible_unicode(raw_body)).strip()
                    card = {
                        "card_id": doc.card_id,
                        "doc_id": doc.doc_id,
                        "title": doc.title,
                        "body": clean_body,
                        "tags": doc.tags,
                        "aliases": doc.aliases,
                        "anchors": doc.anchors,
                        "priority": doc.priority,
                        "card_type": doc.source,
                        "updated_at": doc.updated_at,
                        "origin_tier": "project-repo",
                    }
                    if not _is_export_card_safe(card, raw_disk=raw_disk):
                        skipped_unsafe += 1
                        continue
                    candidates.append(card)

        if include_global and conn is not None:
            cols = get_document_columns(conn)
            sel_cols = (
                "doc_id, card_id, source, title, tags, path, updated_at, status, stale_after, verified_at"
            )
            if "anchors" in cols:
                sel_cols += ", anchors"
            if "priority" in cols:
                sel_cols += ", priority"
            if "aliases" in cols:
                sel_cols += ", aliases"
            sql = (
                f"SELECT {sel_cols} FROM documents "  # noqa: S608
                "WHERE scope = 'memory' AND origin = 'global' ORDER BY updated_at DESC"
            )
            proj_tag = f"project:{repo_name}".lower() if repo_name else ""
            for row in conn.execute(sql).fetchall():
                status = str(row["status"] or "stable").lower()
                if status in DEMOTED_STATUSES or is_stale(row["stale_after"], now=now):
                    continue
                ver_at = str(row["verified_at"] or "").strip()
                upd_at = str(row["updated_at"] or "")
                if verified_only and (not ver_at or is_verification_stale(ver_at, upd_at)):
                    continue
                tags = parse_json_str_list(row["tags"])
                tags_low = {t.lower() for t in tags}
                if proj_tag and proj_tag in tags_low:
                    tier = "global-project"
                elif "global" in tags_low:
                    tier = "global-fallback"
                else:
                    continue

                raw_disk = ""
                body = ""
                path_str = str(row["path"] or "")
                if path_str:
                    fpath = Path(path_str)
                    try:
                        check_confined_path(fpath, cfg.memories_dir)
                        if fpath.is_file() and fpath.stat().st_size <= 262144:
                            raw_disk = fpath.read_text(encoding="utf-8", errors="replace")
                            _, raw_body = parse_frontmatter(raw_disk)
                            body = redact_secrets(strip_invisible_unicode(raw_body)).strip()
                    except OSError:
                        body = ""
                raw_source = raw_disk
                if not body:
                    ch_rows = conn.execute(
                        "SELECT raw_text FROM chunks WHERE doc_id = ? ORDER BY chunk_idx ASC",
                        (row["doc_id"],),
                    ).fetchall()
                    raw_stitched = stitch_overlapping_chunks([str(c["raw_text"]) for c in ch_rows])
                    if raw_stitched:
                        raw_source = f"{raw_disk}\n{raw_stitched}" if raw_disk else raw_stitched
                        body = redact_secrets(strip_invisible_unicode(raw_stitched)).strip()
                if not body:
                    continue

                row_keys = set(row.keys())
                card = {
                    "card_id": str(row["card_id"] or row["doc_id"]),
                    "doc_id": str(row["doc_id"]),
                    "title": strip_invisible_unicode(str(row["title"] or "")),
                    "body": body,
                    "tags": tags,
                    "aliases": normalize_aliases(parse_json_str_list(row["aliases"])) if "aliases" in row_keys else [],
                    "anchors": normalize_anchors(parse_json_str_list(row["anchors"])) if "anchors" in row_keys else [],
                    "priority": normalize_priority(row["priority"]) if "priority" in row_keys else "normal",
                    "card_type": str(row["source"] or "learning"),
                    "updated_at": upd_at,
                    "origin_tier": tier,
                }
                if not _is_export_card_safe(card, raw_disk=raw_source):
                    skipped_unsafe += 1
                    continue
                candidates.append(card)
    finally:
        if conn is not None:
            conn.close()

    deduped: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for card in candidates:
        cid = str(card["card_id"])
        if cid in seen_ids:
            continue
        seen_ids.add(cid)
        deduped.append(card)
    deduped.sort(key=_export_score, reverse=True)
    return deduped, skipped_unsafe, untrusted_notice


def _render_export_block(cards: list[dict[str, Any]], *, fmt: str, max_chars: int | None) -> tuple[str, int]:
    subtitle_map = {
        "agents-md": "## Project Engineering Rules (rotless)",
        "claude-md": "## Claude Code Project Rules (rotless)",
        "markdown": "## Memory Export (rotless)",
    }
    header = f"{EXPORT_BEGIN_MARKER}\n{subtitle_map[fmt]}\n"
    footer = f"\n{EXPORT_END_MARKER}\n"
    if not cards:
        empty_block = f"{header}\n_No active exportable cards._\n{footer}"
        return empty_block, 0

    rendered_cards: list[str] = []
    used = len(header) + len(footer)
    for card in cards:
        badges: list[str] = []
        prio = str(card.get("priority") or "normal")
        if prio != "normal":
            badges.append(f"[{prio}]")
        ctype = str(card.get("card_type") or "learning")
        badges.append(f"[{ctype}]")
        meta_parts: list[str] = []
        if card.get("tags"):
            meta_parts.append(f"tags: {', '.join(card['tags'])}")
        if card.get("anchors"):
            meta_parts.append(f"anchors: {', '.join(card['anchors'])}")
        meta_line = _sanitize_export_text(f"*{' · '.join(meta_parts)}*\n\n") if meta_parts else ""
        safe_title = re.sub(r"[\r\n]+", " ", _sanitize_export_text(str(card.get("title") or ""))).strip()
        safe_body = _sanitize_export_text(str(card.get("body") or ""))
        section = _close_open_fence(f"### {safe_title} {' '.join(badges)}\n{meta_line}{safe_body}\n")
        sep = "\n" if rendered_cards else ""
        if max_chars is not None and used + len(sep) + len(section) > max_chars:
            if not rendered_cards:
                avail = max(40, max_chars - used - 20)
                section = _close_open_fence(section[:avail].rstrip() + "...\n")
                rendered_cards.append(section)
            break
        rendered_cards.append(sep + section)
        used += len(sep) + len(section)

    block = header + "\n" + "".join(rendered_cards) + footer
    return block, len(rendered_cards)


def _detect_newline(text: str) -> str:
    crlf_count = text.count("\r\n")
    lf_only_count = text.count("\n") - crlf_count
    return "\r\n" if crlf_count > 0 and crlf_count >= lf_only_count else "\n"


def _apply_newline(text: str, nl: str) -> str:
    if nl == "\n":
        return text
    return text.replace("\r\n", "\n").replace("\n", nl)


def _write_export_target(
    target: Path,
    fenced_block: str,
    *,
    fmt: str,
    allowed_root: Path | None,
    append: bool,
    replace: bool,
) -> str:
    check_confined_path(target, allowed_root)
    doc_titles = {
        "agents-md": "# AGENTS.md\n\n",
        "claude-md": "# CLAUDE.md\n\n",
        "markdown": "# Project Memories\n\n",
    }
    if not target.exists():
        atomic_write_text(target, doc_titles[fmt] + fenced_block, allowed_root=allowed_root, mode=0o644)
        return "created"

    raw_bytes = target.read_bytes()
    expected_sha = sha256_bytes(raw_bytes)
    existing_text = raw_bytes.decode("utf-8")
    nl = _detect_newline(existing_text)
    formatted_block = _apply_newline(fenced_block, nl)
    begins, ends = _find_export_markers(existing_text)

    if replace:
        atomic_write_text(
            target,
            _apply_newline(doc_titles[fmt], nl) + formatted_block,
            expected_sha256=expected_sha,
            allowed_root=allowed_root,
        )
        return "replaced"

    if len(begins) == 1 and len(ends) == 1 and begins[0] < ends[0]:
        lines = existing_text.splitlines(keepends=True)
        replacement_lines = formatted_block.splitlines(keepends=True)
        updated = "".join([*lines[: begins[0]], *replacement_lines, *lines[ends[0] + 1 :]])
        atomic_write_text(target, updated, expected_sha256=expected_sha, allowed_root=allowed_root)
        return "updated_block"

    if len(begins) == 0 and len(ends) == 0:
        if append:
            prefix = existing_text.rstrip()
            updated = (prefix + nl + nl if prefix else "") + formatted_block
            atomic_write_text(target, updated, expected_sha256=expected_sha, allowed_root=allowed_root)
            return "appended"
        raise ValueError(
            f"Refusing to overwrite existing file without rotless markers: {target}. "
            "Add <!-- rotless:begin --> / <!-- rotless:end --> or pass --append / --replace."
        )

    raise ValueError(f"Malformed or multiple rotless marker blocks in {target}; resolve markers manually.")


def run_export(
    cfg: RotlessConfig,
    *,
    fmt: str = "agents-md",
    output_path: str | Path | None = None,
    append: bool = False,
    replace: bool = False,
    verified_only: bool = False,
    include_global: bool = False,
    max_chars: int | None = None,
    cwd: Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Compile active safe memory cards into fenced Markdown for stdout or safe -o write."""
    if fmt not in _EXPORT_FORMATS:
        raise ValueError(f"Invalid --format '{fmt}'; expected one of: {', '.join(_EXPORT_FORMATS)}.")
    if append and replace:
        raise ValueError("Specify at most one of --append or --replace.")
    if (append or replace) and output_path is None:
        raise ValueError("--append and --replace require -o <path>.")
    if max_chars is not None and max_chars < 120:
        raise ValueError("--max-chars must be >= 120.")

    git_ctx = find_git_context(cwd)
    if git_ctx is None and not include_global:
        raise ValueError("rotless export requires running inside a git repository (or pass --include-global).")

    project_root = git_ctx[0] if git_ctx is not None else None
    repo_key = sha256_text(str(git_ctx[1].resolve()))[:8] if git_ctx is not None else ""
    repo_name = git_ctx[2] if git_ctx is not None else ""

    ref_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    cards, skipped_unsafe, untrusted_notice = _collect_export_cards(
        cfg,
        project_root=project_root,
        repo_key=repo_key,
        repo_name=repo_name,
        verified_only=verified_only,
        include_global=include_global,
        now=ref_now,
    )
    fenced_block, exported_count = _render_export_block(cards, fmt=fmt, max_chars=max_chars)

    write_mode = "stdout"
    resolved_output = ""
    if output_path is not None:
        target = Path(output_path).expanduser()
        if not target.is_absolute():
            target = (cwd or Path.cwd()) / target
        write_mode = _write_export_target(
            target,
            fenced_block,
            fmt=fmt,
            allowed_root=project_root,
            append=append,
            replace=replace,
        )
        resolved_output = str(target)

    return {
        "format": fmt,
        "mode": write_mode,
        "output_path": resolved_output,
        "exported_count": exported_count,
        "skipped_unsafe": skipped_unsafe,
        "untrusted_notice": untrusted_notice,
        "char_count": len(fenced_block),
        "content": fenced_block,
    }
