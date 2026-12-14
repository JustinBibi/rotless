"""Single write entrypoint for memory cards (add, edit, archive, verify, supersede, promote, delete)."""

from __future__ import annotations

import difflib
import uuid
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

from .anchors import normalize_anchors, normalize_priority, validate_anchors, validate_priority
from .config import RotlessConfig, ensure_memories_dir, ensure_private_dir
from .fs_atomic import (
    CASConflictError,
    atomic_write_text,
    check_confined_path,
    file_lock,
    find_git_context,
    is_path_inside_root,
    launch_temp_editor,
    sha256_bytes,
    sha256_text,
)
from .sources import load_memory_file
from .store import (
    DEMOTED_STATUSES,
    VALID_VERDICTS,
    connect_ro,
    connect_rw,
    delete_document,
    find_similar_memories,
    get_efficacy_map,
    is_project_trusted,
    record_card_verdict,
    resolve_document,
    set_review_decision,
    trust_project,
    upsert_document,
)
from .text_utils import (
    contains_local_abs_path,
    contains_secret,
    derive_title,
    format_frontmatter,
    is_stale,
    is_verification_stale,
    normalize_aliases,
    normalize_tags,
    parse_frontmatter,
    parse_iso_datetime,
    redact_secrets,
    slugify,
    strip_invisible_unicode,
)


class DuplicateCardError(RuntimeError):
    """Raised when an active card closely matches the requested new card."""

    def __init__(self, report: dict[str, Any]) -> None:
        self.report = report
        super().__init__(f"Duplicate warning ({report['create_safety']})")


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sanitize_text(text: str) -> str:
    return redact_secrets(strip_invisible_unicode(text)).strip()


def _has_secret_or_obfuscated(text: str) -> bool:
    return contains_secret(text) or contains_secret(strip_invisible_unicode(text))


def _has_local_path_or_obfuscated(text: str) -> bool:
    return contains_local_abs_path(text) or contains_local_abs_path(strip_invisible_unicode(text))


def _relativize_ref(source_ref: str, project_root: Path | None) -> str:
    ref = strip_invisible_unicode(source_ref or "").strip()
    if not ref:
        return ""
    if project_root is not None:
        try:
            ref_path = Path(ref).expanduser()
            if ref_path.is_absolute():
                rel = ref_path.resolve().relative_to(project_root.resolve())
                return rel.as_posix()
        except (OSError, ValueError):
            pass
    return "" if contains_local_abs_path(ref) else redact_secrets(ref)


_VALID_STATUSES = frozenset({"stable", "superseded", "deprecated", "archived"})
_STRUCTURAL_META_KEYS = frozenset({"id", "created_at", "updated_at", "verified_at", "stale_after", "status", "superseded_by"})


def _validate_future_stale_after(raw: str, ref_now: datetime) -> str:
    clean = raw.strip()
    if not clean:
        return ""
    parsed = parse_iso_datetime(clean)
    if parsed is None:
        raise ValueError(f"Invalid --stale-after date/timestamp: {clean}")
    if parsed <= ref_now:
        raise ValueError("--stale-after must be in the future.")
    return clean


def _iter_frontmatter_strings(meta: dict[str, Any]) -> Iterator[tuple[str, str]]:
    for key, val in meta.items():
        if isinstance(val, str):
            yield key, val
        elif isinstance(val, (list, tuple)):
            for item in val:
                if item is not None:
                    yield key, str(item)


def assert_project_card_safe(
    meta: dict[str, Any],
    body: str,
    project_root: Path | None,
    *,
    action: str,
) -> None:
    """Fail-closed check blocking unredacted secrets or workstation paths, including obfuscated Unicode."""
    unsafe = _has_secret_or_obfuscated(body) or _has_local_path_or_obfuscated(body)
    if not unsafe:
        for key, text in _iter_frontmatter_strings(meta):
            if _has_secret_or_obfuscated(text):
                unsafe = True
                break
            if _has_local_path_or_obfuscated(text):
                clean_text = strip_invisible_unicode(text)
                if key == "source_ref" and project_root is not None and is_path_inside_root(clean_text, project_root):
                    continue
                unsafe = True
                break
    if unsafe:
        raise ValueError(
            f"Refusing {action}: detected unredacted secret or workstation-specific path. "
            "Sanitize the content or pass --allow-redacted."
        )


_assert_project_card_safe = assert_project_card_safe


def _sanitize_frontmatter(
    meta: dict[str, Any],
    *,
    origin: str,
    project_root: Path | None,
) -> dict[str, Any]:
    cleaned: dict[str, Any] = {}
    for key, val in meta.items():
        if key in _STRUCTURAL_META_KEYS:
            cleaned[key] = val
        elif key == "source_ref":
            raw_ref = str(val or "").strip()
            cleaned[key] = (
                _relativize_ref(raw_ref, project_root)
                if origin == "project"
                else _sanitize_text(raw_ref)
            )
        elif isinstance(val, str):
            cleaned[key] = _sanitize_text(val)
        elif isinstance(val, list):
            cleaned[key] = [
                s
                for item in val
                if (s := _sanitize_text(str(item)))
            ]
        else:
            cleaned[key] = val
    return cleaned


def _assert_row_project_trusted(conn: Any, row: Any) -> None:
    """Fail-closed check ensuring project-origin cards belong to an explicitly trusted repo."""
    if str(row["origin"]) == "project":
        proj_root = str(row["project_root"] or "").strip()
        if not proj_root or not is_project_trusted(conn, Path(proj_root)):
            raise ValueError(
                f"Refusing project-scoped operation on untrusted repository '{proj_root or '<unknown>'}'. "
                "Inspect .rotless/memories and run 'rotless trust' from CLI first."
            )


def _resolve_memory_card(
    conn: Any,
    cfg: RotlessConfig,
    id_or_prefix: str,
    *,
    action: str,
    require_trusted_project: bool = False,
    not_found_label: str = "Card",
) -> tuple[Any, Path, Path]:
    row = resolve_document(conn, id_or_prefix)
    if row is None:
        raise LookupError(f"{not_found_label} not found: {id_or_prefix}")
    if str(row["scope"]) != "memory":
        raise ValueError(f"Refusing to {action} non-memory document: {row['doc_id']}")
    if require_trusted_project:
        _assert_row_project_trusted(conn, row)
    fpath = Path(str(row["path"]))
    allowed_root = _allowed_root_for_row(cfg, row)
    check_confined_path(fpath, allowed_root)
    if not fpath.is_file():
        raise ValueError(f"Unsafe or missing card file: {fpath}")
    return row, fpath, allowed_root


def _reload_and_upsert(conn: Any, cfg: RotlessConfig, fpath: Path, row: Any) -> Any:
    doc = load_memory_file(
        fpath,
        cfg,
        origin=str(row["origin"]),
        project_root=str(row["project_root"] or ""),
        repo_key=str(row["repo_key"] or ""),
    )
    if doc is not None:
        upsert_document(conn, doc)
    return doc


def add_card(
    cfg: RotlessConfig,
    content: str,
    *,
    tags: list[str] | str = "",
    aliases: list[str] | str = "",
    title: str = "",
    card_type: str = "learning",
    priority: str = "normal",
    anchors: list[str] | str = "",
    local: bool = False,
    cwd: Path | None = None,
    stale_after: str = "",
    verified: bool = False,
    source_session: str = "",
    source_ref: str = "",
    from_candidate: str = "",
    force: bool = False,
    allow_redacted: bool = False,
    auto_project_tag: bool = True,
    lock_held: bool = False,
) -> dict[str, Any]:
    """Create a new Markdown memory card atomically and upsert it into SQLite."""
    raw_content = (content or "").strip()
    if not raw_content:
        raise ValueError("Memory content cannot be empty.")

    clean_priority = validate_priority(priority)
    anchor_list = validate_anchors(anchors)
    raw_aliases = normalize_aliases(aliases)

    tag_list = normalize_tags(tags)
    if not tag_list:
        tag_list = ["memory"]

    git_ctx = find_git_context(cwd)
    if local and git_ctx is None:
        raise ValueError("--local requires running inside a git repository.")

    if local and git_ctx is not None:
        project_root, common_dir, repo_name = git_ctx
        if not allow_redacted:
            assert_project_card_safe(
                {
                    "title": title.strip(),
                    "tags": tag_list,
                    "aliases": raw_aliases,
                    "type": card_type.strip(),
                    "source_session": source_session.strip(),
                    "source_ref": source_ref.strip(),
                    "anchors": anchor_list,
                },
                raw_content,
                project_root,
                action="--local write",
            )
        clean_ref = _relativize_ref(source_ref, project_root)
    else:
        clean_ref = _sanitize_text(source_ref)

    clean_content = _sanitize_text(raw_content)
    if not clean_content:
        raise ValueError("Memory content is empty after sanitization.")

    if git_ctx is not None and auto_project_tag and not local:
        proj_tag = f"project:{git_ctx[2]}"
        if proj_tag.lower() not in {t.lower() for t in tag_list}:
            tag_list.append(proj_tag)

    card_title = _sanitize_text(title) or derive_title(clean_content)
    clean_type = _sanitize_text(card_type or "learning") or "learning"
    clean_session = _sanitize_text(source_session)
    clean_tags = [t for x in tag_list if (t := _sanitize_text(x))] or ["memory"]
    clean_aliases = normalize_aliases([_sanitize_text(a) for a in raw_aliases])
    uid = str(uuid.uuid4())
    now = _now_iso()

    lock_ctx = nullcontext() if lock_held else file_lock(cfg.sync_lock_path)
    with lock_ctx:
        conn = connect_rw(cfg.db_path)
        try:
            if not force:
                dup = find_similar_memories(conn, card_title, clean_content)
                if dup["create_safety"] in ("exists", "probable"):
                    raise DuplicateCardError(dup)

            if local and git_ctx is not None:
                project_root, common_dir, repo_name = git_ctx
                repo_key = sha256_text(str(common_dir.resolve()))[:8]
                mem_dir = project_root / ".rotless" / "memories"
                allowed_root = project_root
                origin = "project"
                proj_root_str = str(project_root.resolve())
                trust_project(conn, project_root, repo_key, repo_name)
            else:
                ensure_private_dir(cfg.data_dir)
                mem_dir = ensure_memories_dir(cfg)
                allowed_root = cfg.memories_dir
                origin = "global"
                proj_root_str = ""
                repo_key = ""

            fname = f"{now[:10]}_{slugify(card_title)}_{uid[:8]}.md"
            fpath = mem_dir / fname
            meta: dict[str, Any] = {
                "id": uid,
                "title": card_title,
                "type": clean_type,
                "tags": clean_tags,
                "status": "stable",
                "created_at": now,
                "updated_at": now,
                "source_session": clean_session,
                "source_ref": clean_ref,
            }
            if clean_aliases:
                meta["aliases"] = clean_aliases
            if clean_priority != "normal":
                meta["priority"] = clean_priority
            if anchor_list:
                meta["anchors"] = anchor_list
            if stale_after.strip():
                meta["stale_after"] = stale_after.strip()
            if verified:
                meta["verified_at"] = now

            atomic_write_text(
                fpath,
                format_frontmatter(meta) + clean_content + "\n",
                allowed_root=allowed_root,
                mode=0o600 if not local else 0o644,
            )
            doc = load_memory_file(
                fpath,
                cfg,
                origin=origin,
                project_root=proj_root_str,
                repo_key=repo_key,
            )
            doc_id = doc.doc_id if doc else f"mem:{origin}:{uid}"
            if doc is not None:
                upsert_document(conn, doc)
            if from_candidate.strip():
                set_review_decision(
                    conn,
                    from_candidate.strip(),
                    "distilled",
                    "approved",
                    target_doc_id=doc_id,
                )
            conn.commit()
            return {
                "id": doc_id,
                "card_id": uid,
                "origin": origin,
                "path": str(fpath),
                "title": card_title,
                "tags": clean_tags,
                "aliases": clean_aliases,
                "priority": clean_priority,
                "anchors": anchor_list,
            }
        finally:
            conn.close()


def _allowed_root_for_row(cfg: RotlessConfig, row: Any) -> Path:
    if str(row["origin"]) == "project" and row["project_root"]:
        return Path(str(row["project_root"]))
    return cfg.memories_dir


def supersede_card(
    cfg: RotlessConfig,
    old_id: str,
    *,
    by_id: str | None = None,
    new_content: str | None = None,
    tags: list[str] | str = "",
    title: str = "",
    from_candidate: str = "",
    apply: bool = False,
    verified: bool = True,
    cwd: Path | None = None,
    require_trusted_project: bool = False,
) -> dict[str, Any]:
    """Supersede an existing card with either an existing card ID or inline new content."""
    if not by_id and not (new_content and new_content.strip()):
        raise ValueError("Provide either --by <replacement_id> or new replacement content.")

    with file_lock(cfg.sync_lock_path):
        conn = connect_rw(cfg.db_path)
        try:
            old_row, old_path, old_allowed_root = _resolve_memory_card(
                conn,
                cfg,
                old_id,
                action="supersede",
                require_trusted_project=require_trusted_project,
            )

            raw_bytes = old_path.read_bytes()
            expected_sha = sha256_bytes(raw_bytes)
            old_text = raw_bytes.decode("utf-8")
            meta, body = parse_frontmatter(old_text)
            old_db_status = str(old_row["status"] or "stable").strip().lower()
            old_disk_status = str(meta.get("status") or old_db_status or "stable").strip().lower()
            if old_db_status in DEMOTED_STATUSES or old_disk_status in DEMOTED_STATUSES:
                eff_old_status = old_disk_status if old_disk_status in DEMOTED_STATUSES else old_db_status
                raise ValueError(f"Refusing to supersede {eff_old_status} card: {old_row['doc_id']}")

            new_card_info: dict[str, Any] | None = None
            target_card_id: str
            target_doc_id: str

            if by_id:
                new_row, new_path, _ = _resolve_memory_card(
                    conn,
                    cfg,
                    by_id,
                    action="supersede",
                    require_trusted_project=require_trusted_project,
                    not_found_label="Replacement card",
                )
                if str(new_row["doc_id"]) == str(old_row["doc_id"]):
                    raise ValueError("Cannot supersede a card with itself.")
                new_db_status = str(new_row["status"] or "stable").strip().lower()
                new_meta, _ = parse_frontmatter(new_path.read_text(encoding="utf-8"))
                new_disk_status = str(new_meta.get("status") or new_db_status or "stable").strip().lower()
                if new_db_status in DEMOTED_STATUSES or new_disk_status in DEMOTED_STATUSES:
                    eff_new_status = new_disk_status if new_disk_status in DEMOTED_STATUSES else new_db_status
                    raise ValueError(f"Refusing to supersede by {eff_new_status} card: {new_row['doc_id']}")
                target_card_id = str(new_row["card_id"] or new_row["doc_id"])
                target_doc_id = str(new_row["doc_id"])
            else:
                target_card_id = "<new-card-id>"
                target_doc_id = "<new-card-id>"

            if apply and new_content and not by_id:
                old_tags = meta.get("tags") or []
                merged_tags = normalize_tags(tags) if tags else normalize_tags(old_tags)
                is_local = str(old_row["origin"]) == "project"
                proj_cwd = (
                    (Path(str(old_row["project_root"])) if old_row["project_root"] else cwd)
                    if is_local
                    else None
                )
                conn.close()
                new_card_info = add_card(
                    cfg,
                    new_content,
                    tags=merged_tags,
                    title=title,
                    local=is_local,
                    cwd=proj_cwd,
                    verified=verified,
                    force=True,
                    auto_project_tag=is_local,
                    lock_held=True,
                )
                conn = connect_rw(cfg.db_path)
                target_card_id = str(new_card_info["card_id"])
                target_doc_id = str(new_card_info["id"])

            meta["status"] = "superseded"
            meta["superseded_by"] = target_card_id
            meta["updated_at"] = _now_iso()
            new_text = format_frontmatter(meta) + body
            diff = "".join(
                difflib.unified_diff(
                    old_text.splitlines(keepends=True),
                    new_text.splitlines(keepends=True),
                    fromfile=f"a/{old_path.name}",
                    tofile=f"b/{old_path.name}",
                )
            )
            if not apply:
                return {
                    "applied": False,
                    "old_doc_id": str(old_row["doc_id"]),
                    "new_doc_id": target_doc_id,
                    "diff": diff,
                }

            atomic_write_text(
                old_path,
                new_text,
                expected_sha256=expected_sha,
                allowed_root=old_allowed_root,
            )
            doc = load_memory_file(
                old_path,
                cfg,
                origin=str(old_row["origin"]),
                project_root=str(old_row["project_root"]),
                repo_key=str(old_row["repo_key"]),
            )
            if doc is not None:
                upsert_document(conn, doc)
            if from_candidate.strip():
                set_review_decision(
                    conn,
                    from_candidate.strip(),
                    "distilled",
                    "superseded",
                    target_doc_id=target_doc_id,
                )
            conn.commit()
            return {
                "applied": True,
                "old_doc_id": str(old_row["doc_id"]),
                "new_doc_id": target_doc_id,
                "path": str(old_path),
                "created_card": new_card_info,
            }
        finally:
            conn.close()


def delete_card(cfg: RotlessConfig, id_or_prefix: str) -> dict[str, Any]:
    """Delete a memory card from disk (confined to allowed root) and SQLite."""
    with file_lock(cfg.sync_lock_path):
        conn = connect_rw(cfg.db_path)
        try:
            row = resolve_document(conn, id_or_prefix)
            if row is None:
                raise LookupError(f"Card not found: {id_or_prefix}")
            if str(row["scope"]) != "memory":
                raise ValueError(f"Refusing to delete non-memory document: {row['doc_id']}")
            fpath = Path(str(row["path"]))
            if fpath.is_symlink():
                raise OSError(f"Refusing to unlink symlink: {fpath}")
            raw_allowed_root = _allowed_root_for_row(cfg, row)
            if raw_allowed_root.is_symlink():
                raise OSError(f"Refusing symlink root: {raw_allowed_root}")
            allowed_root = raw_allowed_root.resolve()
            if fpath.exists():
                real = fpath.resolve(strict=True)
                if not real.is_relative_to(allowed_root):
                    raise OSError(f"Refusing to delete file outside vault: {fpath}")
                fpath.unlink()
            delete_document(conn, str(row["doc_id"]))
            conn.commit()
            return {"deleted": str(row["doc_id"]), "path": str(fpath)}
        finally:
            conn.close()


def _efficacy_summary(raw: dict[str, Any] | None) -> dict[str, Any]:
    if raw is None:
        return {
            "injections": 0,
            "helped": 0,
            "no_effect": 0,
            "hurt": 0,
            "last_verdict": "",
        }
    return {
        "injections": int(raw.get("injections") or 0),
        "helped": int(raw.get("helped") or 0),
        "no_effect": int(raw.get("no_effect") or 0),
        "hurt": int(raw.get("hurt") or 0),
        "last_verdict": str(raw.get("last_verdict") or ""),
    }


def verify_card(
    cfg: RotlessConfig,
    id_or_prefix: str,
    *,
    stale_after: str = "",
    extend_days: int | None = None,
    clear_stale: bool = False,
    verdict: str | None = None,
    now: datetime | None = None,
    require_trusted_project: bool = False,
) -> dict[str, Any]:
    """Refresh verified_at/updated_at via CAS and/or record local-only efficacy verdict."""
    clean_verdict: str | None = None
    if verdict is not None:
        clean_verdict = verdict.strip().lower()
        if clean_verdict not in VALID_VERDICTS:
            raise ValueError(f"Invalid verdict '{verdict}'; expected one of: helped, no_effect, hurt.")

    clean_stale = stale_after.strip()
    has_stale_flag = any((clean_stale, extend_days is not None, clear_stale))
    if clean_verdict in ("no_effect", "hurt") and has_stale_flag:
        raise ValueError(
            f"Cannot combine --verdict {clean_verdict} with --stale-after, --extend, or --clear-stale."
        )

    opt_count = sum(bool(x) for x in (clean_stale, extend_days is not None, clear_stale))
    if opt_count > 1:
        raise ValueError("Specify at most one of --stale-after, --extend, or --clear-stale.")

    ref_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    now_iso = ref_now.strftime("%Y-%m-%dT%H:%M:%SZ")
    if clean_stale:
        _validate_future_stale_after(clean_stale, ref_now)
    if extend_days is not None and extend_days < 1:
        raise ValueError("--extend must be >= 1 day.")

    with file_lock(cfg.sync_lock_path):
        conn = connect_rw(cfg.db_path)
        try:
            row, fpath, allowed_root = _resolve_memory_card(
                conn,
                cfg,
                id_or_prefix,
                action="verify",
                require_trusted_project=require_trusted_project,
            )
            card_id = str(row["card_id"] or row["doc_id"])

            raw_bytes = fpath.read_bytes()
            expected_sha = sha256_bytes(raw_bytes)
            meta, body = parse_frontmatter(raw_bytes.decode("utf-8"))
            status = str(meta.get("status") or row["status"] or "stable").strip().lower()
            if status in DEMOTED_STATUSES:
                raise ValueError(f"Refusing to verify {status} card: {row['doc_id']}")

            if clean_verdict in ("no_effect", "hurt"):
                # Update SQLite efficacy telemetry only; leave Markdown completely untouched.
                eff = record_card_verdict(conn, card_id, clean_verdict, now_iso)
                conn.commit()
                return {
                    "doc_id": str(row["doc_id"]),
                    "card_id": card_id,
                    "path": str(fpath),
                    "verified_at": str(row["verified_at"] or ""),
                    "stale_after": str(row["stale_after"] or ""),
                    "verdict": clean_verdict,
                    "markdown_updated": False,
                    "efficacy": _efficacy_summary(eff),
                }

            cur_stale = str(meta.get("stale_after") or "").strip()
            if clean_stale:
                meta["stale_after"] = clean_stale
            elif extend_days is not None:
                meta["stale_after"] = (ref_now + timedelta(days=extend_days)).strftime("%Y-%m-%d")
            elif clear_stale:
                meta.pop("stale_after", None)
            elif cur_stale and is_stale(cur_stale, now=ref_now):
                raise ValueError(
                    f"Card {row['doc_id']} has expired stale_after '{cur_stale}'. "
                    "Pass --extend <days>, --stale-after <YYYY-MM-DD>, or --clear-stale explicitly."
                )

            meta["verified_at"] = now_iso
            meta["updated_at"] = now_iso
            new_text = format_frontmatter(meta) + body
            atomic_write_text(
                fpath,
                new_text,
                expected_sha256=expected_sha,
                allowed_root=allowed_root,
            )
            _reload_and_upsert(conn, cfg, fpath, row)
            if clean_verdict == "helped":
                eff_row: dict[str, Any] | None = record_card_verdict(conn, card_id, "helped", now_iso)
            else:
                eff_row = get_efficacy_map(conn).get(card_id)
            conn.commit()
            return {
                "doc_id": str(row["doc_id"]),
                "card_id": card_id,
                "path": str(fpath),
                "verified_at": now_iso,
                "stale_after": str(meta.get("stale_after") or ""),
                "verdict": clean_verdict,
                "markdown_updated": True,
                "efficacy": _efficacy_summary(eff_row),
            }
        finally:
            conn.close()


def _validate_promote_source(
    cfg: RotlessConfig,
    conn: Any,
    id_or_prefix: str,
    project_root: Path,
    allow_redacted: bool,
) -> tuple[Any, Path, bytes, dict[str, Any], str]:
    old_row = resolve_document(conn, id_or_prefix)
    if old_row is None:
        raise LookupError(f"Card not found: {id_or_prefix}")
    if str(old_row["scope"]) != "memory":
        raise ValueError(f"Refusing to promote non-memory document: {old_row['doc_id']}")
    if str(old_row["origin"]) != "global":
        raise ValueError(f"Card {old_row['doc_id']} is already project-local.")

    old_path = Path(str(old_row["path"]))
    check_confined_path(old_path, cfg.memories_dir)
    if not old_path.is_file():
        raise ValueError(f"Unsafe or missing card file: {old_path}")

    raw_bytes = old_path.read_bytes()
    meta, body = parse_frontmatter(raw_bytes.decode("utf-8"))
    status = str(meta.get("status") or old_row["status"] or "stable").strip().lower()
    if status in DEMOTED_STATUSES:
        raise ValueError(f"Refusing to promote {status} card: {old_row['doc_id']}")

    if not allow_redacted:
        audit_meta = dict(meta)
        audit_meta["title"] = str(meta.get("title") or derive_title(body))
        assert_project_card_safe(audit_meta, body, project_root, action="promote")
    return old_row, old_path, raw_bytes, meta, body


def promote_card(
    cfg: RotlessConfig,
    id_or_prefix: str,
    *,
    cwd: Path | None = None,
    keep_global: bool = False,
    allow_redacted: bool = False,
    force: bool = False,
    apply: bool = False,
) -> dict[str, Any]:
    """Graduate a global memory card into <repo>/.rotless/memories/ (dry-run by default)."""
    git_ctx = find_git_context(cwd)
    if git_ctx is None:
        raise ValueError("promote requires running inside a git repository.")
    project_root, common_dir, repo_name = git_ctx

    with file_lock(cfg.sync_lock_path):
        conn = connect_rw(cfg.db_path)
        try:
            old_row, old_path, raw_bytes, meta, body = _validate_promote_source(
                cfg, conn, id_or_prefix, project_root, allow_redacted
            )
            expected_sha = sha256_bytes(raw_bytes)
            old_text = raw_bytes.decode("utf-8")
            now = _now_iso()

            clean_body = _sanitize_text(body)
            if not clean_body:
                raise ValueError("Memory content is empty after sanitization.")
            raw_title = str(meta.get("title") or derive_title(clean_body))
            clean_title = _sanitize_text(raw_title) or derive_title(clean_body)
            clean_ref = _relativize_ref(str(meta.get("source_ref") or ""), project_root)

            new_card_id = str(uuid.uuid4()) if keep_global else str(meta.get("id") or old_row["card_id"])
            fname = f"{now[:10]}_{slugify(clean_title)}_{new_card_id[:8]}.md"
            target_path = project_root / ".rotless" / "memories" / fname
            proj_hash = sha256_text(str(project_root.resolve()))[:8]
            target_doc_id = f"mem:proj:{proj_hash}:{new_card_id}"
            if not force and (
                target_path.exists()
                or conn.execute("SELECT 1 FROM documents WHERE doc_id = ?", (target_doc_id,)).fetchone() is not None
            ):
                raise ValueError(f"Target project card already exists: {target_path}. Pass --force to overwrite.")

            promoted_meta = _sanitize_frontmatter(
                {k: v for k, v in meta.items() if k != "superseded_by"},
                origin="project",
                project_root=project_root,
            )
            proj_tag_lower = f"project:{repo_name}".lower()
            new_tags = [t for t in normalize_tags(promoted_meta.get("tags") or []) if t.lower() != proj_tag_lower]
            if not new_tags:
                new_tags = ["memory"]
            promoted_meta.update(
                {
                    "id": new_card_id,
                    "title": clean_title,
                    "type": _sanitize_text(str(meta.get("type") or "learning")) or "learning",
                    "tags": new_tags,
                    "status": "stable",
                    "created_at": str(meta.get("created_at") or now),
                    "updated_at": now,
                    "source_session": _sanitize_text(str(meta.get("source_session") or "")),
                    "source_ref": clean_ref,
                }
            )
            if str(meta.get("stale_after") or "").strip():
                promoted_meta["stale_after"] = str(meta["stale_after"]).strip()
            if "aliases" in meta:
                norm_aliases = normalize_aliases(promoted_meta.get("aliases"))
                if norm_aliases:
                    promoted_meta["aliases"] = norm_aliases
                else:
                    promoted_meta.pop("aliases", None)
            if "anchors" in meta:
                norm_anchors = validate_anchors(meta.get("anchors"))
                if norm_anchors:
                    promoted_meta["anchors"] = norm_anchors
                else:
                    promoted_meta.pop("anchors", None)
            if "priority" in meta:
                clean_prio = validate_priority(str(meta.get("priority") or ""))
                if clean_prio == "normal":
                    promoted_meta.pop("priority", None)
                else:
                    promoted_meta["priority"] = clean_prio
            orig_verified = str(meta.get("verified_at") or "").strip()
            if orig_verified:
                if not is_verification_stale(orig_verified, meta.get("updated_at") or old_row["updated_at"]):
                    promoted_meta["verified_at"] = now
                else:
                    promoted_meta["verified_at"] = orig_verified
            promoted_text = format_frontmatter(promoted_meta) + clean_body + "\n"

            old_diff = ""
            updated_old_text = ""
            if keep_global:
                old_meta = dict(meta)
                old_meta["status"] = "superseded"
                old_meta["superseded_by"] = new_card_id
                old_meta["updated_at"] = now
                updated_old_text = format_frontmatter(old_meta) + body
                old_diff = "".join(
                    difflib.unified_diff(
                        old_text.splitlines(keepends=True),
                        updated_old_text.splitlines(keepends=True),
                        fromfile=f"a/{old_path.name}",
                        tofile=f"b/{old_path.name}",
                    )
                )

            mode = "keep_global" if keep_global else "move"
            if not apply:
                return {
                    "applied": False,
                    "mode": mode,
                    "old_doc_id": str(old_row["doc_id"]),
                    "old_path": str(old_path),
                    "target_path": str(target_path),
                    "new_doc_id": target_doc_id,
                    "new_card_id": new_card_id,
                    "preview": promoted_text,
                    "old_diff": old_diff,
                }

            if sha256_bytes(old_path.read_bytes()) != expected_sha:
                raise CASConflictError(f"CAS conflict on {old_path} before promote.")

            created_new_target = not target_path.exists()
            atomic_write_text(target_path, promoted_text, allowed_root=project_root, mode=0o644)
            try:
                repo_key = sha256_text(str(common_dir.resolve()))[:8]
                trust_project(conn, project_root, repo_key, repo_name)
                new_doc = load_memory_file(
                    target_path,
                    cfg,
                    origin="project",
                    project_root=str(project_root.resolve()),
                    repo_key=repo_key,
                )
                if new_doc is not None:
                    upsert_document(conn, new_doc)

                if keep_global:
                    atomic_write_text(
                        old_path,
                        updated_old_text,
                        expected_sha256=expected_sha,
                        allowed_root=cfg.memories_dir,
                    )
                    old_doc = load_memory_file(old_path, cfg, origin="global")
                    if old_doc is not None:
                        upsert_document(conn, old_doc)
                    conn.commit()
                else:
                    if sha256_bytes(old_path.read_bytes()) != expected_sha:
                        raise CASConflictError(f"CAS conflict on {old_path} during cleanup.")
                    delete_document(conn, str(old_row["doc_id"]))
                    conn.commit()
                    old_path.unlink()
            except Exception:
                conn.rollback()
                if created_new_target:
                    target_path.unlink(missing_ok=True)
                raise
            return {
                "applied": True,
                "mode": mode,
                "old_doc_id": str(old_row["doc_id"]),
                "new_doc_id": new_doc.doc_id if new_doc else target_doc_id,
                "new_card_id": new_card_id,
                "old_path": str(old_path),
                "target_path": str(target_path),
            }
        finally:
            conn.close()


def _merge_list_field(
    existing: Any,
    replace_val: list[str] | str | None,
    add_val: list[str] | str | None,
    remove_val: list[str] | str | None,
    normalizer: Callable[[Any], list[str]],
) -> list[str]:
    cur = normalizer(replace_val) if replace_val is not None else normalizer(existing)
    if add_val is not None:
        cur = normalizer([*cur, *normalizer(add_val)])
    if remove_val is not None:
        rem = {x.lower() for x in normalizer(remove_val)}
        cur = [x for x in cur if x.lower() not in rem]
    return cur


def _apply_non_interactive_edits(
    meta: dict[str, Any],
    body: str,
    *,
    title: str | None,
    content: str | None,
    tags: list[str] | str | None,
    add_tags: list[str] | str | None,
    remove_tags: list[str] | str | None,
    aliases: list[str] | str | None,
    add_aliases: list[str] | str | None,
    remove_aliases: list[str] | str | None,
    card_type: str | None,
    priority: str | None,
    anchors: list[str] | str | None,
    add_anchors: list[str] | str | None,
    remove_anchors: list[str] | str | None,
    stale_after: str | None,
    clear_stale: bool,
    ref_now: datetime,
) -> tuple[dict[str, Any], str]:
    new_meta = dict(meta)
    new_body = content.strip() if content is not None else body.strip()
    if title is not None:
        if not title.strip():
            raise ValueError("Card title cannot be empty.")
        new_meta["title"] = title.strip()
    if card_type is not None:
        if not card_type.strip():
            raise ValueError("Card type cannot be empty.")
        new_meta["type"] = card_type.strip()
    if tags is not None or add_tags is not None or remove_tags is not None:
        merged_tags = _merge_list_field(new_meta.get("tags") or [], tags, add_tags, remove_tags, normalize_tags)
        new_meta["tags"] = merged_tags or ["memory"]
    if aliases is not None or add_aliases is not None or remove_aliases is not None:
        merged_aliases = _merge_list_field(
            new_meta.get("aliases") or [], aliases, add_aliases, remove_aliases, normalize_aliases
        )
        if merged_aliases:
            new_meta["aliases"] = merged_aliases
        else:
            new_meta.pop("aliases", None)
    if priority is not None:
        clean_prio = validate_priority(priority)
        if clean_prio == "normal":
            new_meta.pop("priority", None)
        else:
            new_meta["priority"] = clean_prio
    if anchors is not None or add_anchors is not None or remove_anchors is not None:
        merged_anchors = _merge_list_field(
            new_meta.get("anchors") or [], anchors, add_anchors, remove_anchors, validate_anchors
        )
        if merged_anchors:
            new_meta["anchors"] = merged_anchors
        else:
            new_meta.pop("anchors", None)
    if clear_stale:
        new_meta.pop("stale_after", None)
    elif stale_after is not None:
        clean_stale = _validate_future_stale_after(stale_after, ref_now)
        if clean_stale:
            new_meta["stale_after"] = clean_stale
        else:
            new_meta.pop("stale_after", None)
    return new_meta, new_body


def _validate_edited_card(
    new_meta: dict[str, Any],
    new_body: str,
    *,
    origin: str,
    project_root: Path | None,
    allow_redacted: bool,
) -> tuple[dict[str, Any], str]:
    raw_title = str(new_meta.get("title") or "").strip() or derive_title(new_body)
    if origin == "project" and not allow_redacted:
        audit_meta = dict(new_meta)
        audit_meta["title"] = raw_title
        assert_project_card_safe(audit_meta, new_body, project_root, action="edit on project card")

    clean_body = _sanitize_text(new_body)
    if not clean_body:
        raise ValueError("Memory content cannot be empty.")
    sanitized = _sanitize_frontmatter(new_meta, origin=origin, project_root=project_root)
    raw_clean_title = _sanitize_text(raw_title)
    sanitized["title"] = raw_clean_title or derive_title(clean_body)
    sanitized["tags"] = normalize_tags(sanitized.get("tags") or []) or ["memory"]

    if "status" in sanitized:
        clean_status = str(sanitized.get("status") or "stable").strip().lower() or "stable"
        if clean_status not in _VALID_STATUSES:
            opts = ", ".join(sorted(_VALID_STATUSES))
            raise ValueError(f"Invalid card status '{clean_status}'. Expected one of: {opts}.")
        sanitized["status"] = clean_status

    if "stale_after" in sanitized:
        clean_stale = str(sanitized.get("stale_after") or "").strip()
        if clean_stale:
            if parse_iso_datetime(clean_stale) is None:
                raise ValueError(f"Invalid stale_after date/timestamp: {clean_stale}")
            sanitized["stale_after"] = clean_stale
        else:
            sanitized.pop("stale_after", None)

    if "aliases" in sanitized:
        norm_aliases = normalize_aliases(sanitized.get("aliases"))
        if norm_aliases:
            sanitized["aliases"] = norm_aliases
        else:
            sanitized.pop("aliases", None)

    if "anchors" in sanitized:
        norm_anc = validate_anchors(sanitized.get("anchors"))
        if norm_anc:
            sanitized["anchors"] = norm_anc
        else:
            sanitized.pop("anchors", None)

    if "priority" in sanitized:
        clean_prio = validate_priority(str(sanitized.get("priority") or ""))
        if clean_prio == "normal":
            sanitized.pop("priority", None)
        else:
            sanitized["priority"] = clean_prio
    return sanitized, clean_body


def _edit_unchanged_result(doc_id: str, card_id: str, fpath: Path, meta: dict[str, Any]) -> dict[str, Any]:
    return {
        "doc_id": doc_id,
        "card_id": card_id,
        "path": str(fpath),
        "changed": False,
        "verified_at": str(meta.get("verified_at") or ""),
        "needs_verify": False,
        "priority": normalize_priority(meta.get("priority")),
        "anchors": normalize_anchors(meta.get("anchors") or []),
        "aliases": normalize_aliases(meta.get("aliases") or []),
    }


def _apply_edit_verify_policy(
    new_meta: dict[str, Any],
    orig_meta: dict[str, Any],
    row: Any,
    *,
    verify: bool,
    use_interactive: bool,
    ref_now: datetime,
    now_iso: str,
) -> bool:
    orig_verified = str(orig_meta.get("verified_at") or "").strip()
    eff_status = str(new_meta.get("status") or row["status"] or "stable").strip().lower()
    eff_stale = str(new_meta.get("stale_after") or "").strip()
    stale_expired = bool(eff_stale and is_stale(eff_stale, now=ref_now))

    if verify:
        if eff_status in DEMOTED_STATUSES:
            raise ValueError(f"Refusing to verify {eff_status} card: {row['doc_id']}")
        if stale_expired:
            raise ValueError(
                f"Card {row['doc_id']} has expired stale_after '{eff_stale}'. "
                "Pass --stale-after <YYYY-MM-DD> or --clear-stale explicitly."
            )
        new_meta["verified_at"] = now_iso
        return False

    if (
        use_interactive
        and orig_verified
        and eff_status not in DEMOTED_STATUSES
        and not stale_expired
        and not is_verification_stale(orig_verified, orig_meta.get("updated_at") or row["updated_at"])
    ):
        new_meta["verified_at"] = now_iso
        return False

    if orig_verified:
        new_meta["verified_at"] = orig_verified
        return True
    return False


def edit_card(
    cfg: RotlessConfig,
    id_or_prefix: str,
    *,
    title: str | None = None,
    content: str | None = None,
    tags: list[str] | str | None = None,
    add_tags: list[str] | str | None = None,
    remove_tags: list[str] | str | None = None,
    aliases: list[str] | str | None = None,
    add_aliases: list[str] | str | None = None,
    remove_aliases: list[str] | str | None = None,
    card_type: str | None = None,
    priority: str | None = None,
    anchors: list[str] | str | None = None,
    add_anchors: list[str] | str | None = None,
    remove_anchors: list[str] | str | None = None,
    stale_after: str | None = None,
    clear_stale: bool = False,
    verify: bool = False,
    allow_redacted: bool = False,
    interactive: bool | None = None,
    editor_fn: Callable[[str], str | None] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Edit an existing memory card interactively or via field flags with CAS & SQLite sync."""
    if stale_after is not None and clear_stale:
        raise ValueError("Specify at most one of --stale-after or --clear-stale.")

    has_field_updates = any(
        [
            title is not None,
            content is not None,
            tags is not None,
            add_tags is not None,
            remove_tags is not None,
            aliases is not None,
            add_aliases is not None,
            remove_aliases is not None,
            card_type is not None,
            priority is not None,
            anchors is not None,
            add_anchors is not None,
            remove_anchors is not None,
            stale_after is not None,
            clear_stale,
            verify,
        ]
    )
    use_interactive = interactive if interactive is not None else not has_field_updates

    expected_sha = ""
    edited_text: str | None = None
    if use_interactive:
        # Read snapshot and launch $EDITOR outside file_lock so editing never blocks concurrent commands.
        ro_conn = connect_ro(cfg.db_path, busy_timeout_ms=1000)
        read_conn = ro_conn if ro_conn is not None else connect_rw(cfg.db_path)
        try:
            snap_row, snap_path, _ = _resolve_memory_card(read_conn, cfg, id_or_prefix, action="edit")
            snap_bytes = snap_path.read_bytes()
            expected_sha = sha256_bytes(snap_bytes)
            old_text = snap_bytes.decode("utf-8")
            snap_meta, _ = parse_frontmatter(old_text)
            snap_doc_id = str(snap_row["doc_id"])
            snap_card_id = str(snap_meta.get("id") or snap_row["card_id"])
        finally:
            read_conn.close()

        launcher = editor_fn or (lambda txt: launch_temp_editor(txt, prefix="rotless-edit-"))
        edited_text = launcher(old_text)
        if edited_text is None or (edited_text == old_text and not verify):
            return _edit_unchanged_result(snap_doc_id, snap_card_id, snap_path, snap_meta)

    ref_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    now_iso = ref_now.strftime("%Y-%m-%dT%H:%M:%SZ")

    with file_lock(cfg.sync_lock_path):
        conn = connect_rw(cfg.db_path)
        try:
            row, fpath, allowed_root = _resolve_memory_card(conn, cfg, id_or_prefix, action="edit")
            raw_bytes = fpath.read_bytes()
            disk_sha = sha256_bytes(raw_bytes)
            if use_interactive and disk_sha != expected_sha:
                raise CASConflictError(
                    f"CAS conflict on {fpath}: expected {expected_sha[:12]}, got {disk_sha[:12]}"
                )
            if not use_interactive:
                expected_sha = disk_sha

            old_text = raw_bytes.decode("utf-8")
            orig_meta, orig_body = parse_frontmatter(old_text)
            origin = str(row["origin"] or "global")
            proj_root = Path(str(row["project_root"])) if origin == "project" and row["project_root"] else None

            if use_interactive and edited_text is not None:
                new_meta, new_body = parse_frontmatter(edited_text)
                new_meta["id"] = str(orig_meta.get("id") or row["card_id"])
            else:
                new_meta, new_body = _apply_non_interactive_edits(
                    orig_meta,
                    orig_body,
                    title=title,
                    content=content,
                    tags=tags,
                    add_tags=add_tags,
                    remove_tags=remove_tags,
                    aliases=aliases,
                    add_aliases=add_aliases,
                    remove_aliases=remove_aliases,
                    card_type=card_type,
                    priority=priority,
                    anchors=anchors,
                    add_anchors=add_anchors,
                    remove_anchors=remove_anchors,
                    stale_after=stale_after,
                    clear_stale=clear_stale,
                    ref_now=ref_now,
                )

            new_meta, clean_body = _validate_edited_card(
                new_meta,
                new_body,
                origin=origin,
                project_root=proj_root,
                allow_redacted=allow_redacted,
            )
            if not use_interactive and not verify and new_meta == orig_meta and clean_body == orig_body.strip():
                return _edit_unchanged_result(
                    str(row["doc_id"]),
                    str(orig_meta.get("id") or row["card_id"]),
                    fpath,
                    orig_meta,
                )

            needs_verify = _apply_edit_verify_policy(
                new_meta,
                orig_meta,
                row,
                verify=verify,
                use_interactive=use_interactive,
                ref_now=ref_now,
                now_iso=now_iso,
            )
            new_meta["updated_at"] = now_iso
            final_text = format_frontmatter(new_meta) + clean_body + "\n"
            atomic_write_text(
                fpath,
                final_text,
                expected_sha256=expected_sha,
                allowed_root=allowed_root,
            )
            doc = _reload_and_upsert(conn, cfg, fpath, row)
            conn.commit()
            return {
                "doc_id": doc.doc_id if doc else str(row["doc_id"]),
                "card_id": str(new_meta.get("id") or row["card_id"]),
                "path": str(fpath),
                "changed": True,
                "verified_at": str(new_meta.get("verified_at") or ""),
                "needs_verify": needs_verify,
                "priority": str(new_meta.get("priority") or "normal"),
                "anchors": list(new_meta.get("anchors") or []),
                "aliases": list(new_meta.get("aliases") or []),
            }
        finally:
            conn.close()


def archive_card(
    cfg: RotlessConfig,
    id_or_prefix: str,
    *,
    unarchive: bool = False,
) -> dict[str, Any]:
    """Transition a memory card between active ('stable') and 'archived' via CAS."""
    now_iso = _now_iso()
    with file_lock(cfg.sync_lock_path):
        conn = connect_rw(cfg.db_path)
        try:
            row, fpath, allowed_root = _resolve_memory_card(conn, cfg, id_or_prefix, action="archive")

            raw_bytes = fpath.read_bytes()
            expected_sha = sha256_bytes(raw_bytes)
            meta, body = parse_frontmatter(raw_bytes.decode("utf-8"))
            cur_status = str(meta.get("status") or row["status"] or "stable").strip().lower()

            if not unarchive:
                if cur_status == "archived":
                    return {
                        "doc_id": str(row["doc_id"]),
                        "card_id": str(row["card_id"]),
                        "status": "archived",
                        "changed": False,
                        "needs_verify": False,
                        "path": str(fpath),
                    }
                if cur_status == "superseded":
                    raise ValueError(f"Refusing to archive superseded card: {row['doc_id']}")
                target_status = "archived"
            else:
                if cur_status != "archived":
                    raise ValueError(f"Card {row['doc_id']} is not archived (status={cur_status}).")
                target_status = "stable"

            meta["status"] = target_status
            meta["updated_at"] = now_iso
            atomic_write_text(
                fpath,
                format_frontmatter(meta) + body,
                expected_sha256=expected_sha,
                allowed_root=allowed_root,
            )
            _reload_and_upsert(conn, cfg, fpath, row)
            conn.commit()
            needs_verify = bool(unarchive and str(meta.get("verified_at") or "").strip())
            return {
                "doc_id": str(row["doc_id"]),
                "card_id": str(row["card_id"]),
                "status": target_status,
                "changed": True,
                "needs_verify": needs_verify,
                "path": str(fpath),
            }
        finally:
            conn.close()
