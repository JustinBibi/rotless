"""Single write entrypoint for memory cards (add, supersede, delete) with instant SQLite upsert."""

from __future__ import annotations

import difflib
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .config import RotlessConfig, ensure_private_dir
from .fs_atomic import CASConflictError, atomic_write_text, file_lock, find_git_context, sha256_bytes, sha256_text
from .sources import load_memory_file
from .store import (
    DEMOTED_STATUSES,
    connect_rw,
    delete_document,
    find_similar_memories,
    resolve_document,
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


def _relativize_ref(source_ref: str, project_root: Path | None) -> str:
    ref = (source_ref or "").strip()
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


def add_card(
    cfg: RotlessConfig,
    content: str,
    *,
    tags: list[str] | str = "",
    title: str = "",
    card_type: str = "learning",
    local: bool = False,
    cwd: Path | None = None,
    stale_after: str = "",
    verified: bool = False,
    source_session: str = "",
    source_ref: str = "",
    force: bool = False,
    allow_redacted: bool = False,
    auto_project_tag: bool = True,
) -> dict[str, Any]:
    """Create a new Markdown memory card atomically and upsert it into SQLite."""
    raw_content = (content or "").strip()
    if not raw_content:
        raise ValueError("Memory content cannot be empty.")

    git_ctx = find_git_context(cwd)
    if local and git_ctx is None:
        raise ValueError("--local requires running inside a git repository.")

    if local and git_ctx is not None:
        project_root, common_dir, repo_name = git_ctx
        unsafe_ref = bool(
            source_ref.strip()
            and contains_local_abs_path(source_ref)
            and not _is_inside_project(source_ref, project_root)
        )
        if not allow_redacted and (
            contains_secret(raw_content)
            or contains_secret(source_ref)
            or contains_local_abs_path(raw_content)
            or unsafe_ref
        ):
            raise ValueError(
                "Refusing --local write: detected unredacted secret or workstation-specific path. "
                "Sanitize the content or pass --allow-redacted."
            )
        clean_ref = _relativize_ref(source_ref, project_root)
    else:
        clean_ref = redact_secrets(source_ref).strip()

    clean_content = strip_invisible_unicode(redact_secrets(raw_content)).strip()
    if not clean_content:
        raise ValueError("Memory content is empty after sanitization.")

    tag_list = normalize_tags(tags)
    if not tag_list:
        tag_list = ["memory"]
    if git_ctx is not None and auto_project_tag and not local:
        proj_tag = f"project:{git_ctx[2]}"
        if proj_tag.lower() not in {t.lower() for t in tag_list}:
            tag_list.append(proj_tag)

    card_title = strip_invisible_unicode(title.strip() or derive_title(clean_content)).strip()
    uid = str(uuid.uuid4())
    now = _now_iso()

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
            mem_dir = ensure_private_dir(cfg.memories_dir)
            allowed_root = cfg.memories_dir
            origin = "global"
            proj_root_str = ""
            repo_key = ""

        fname = f"{now[:10]}_{slugify(card_title)}_{uid[:8]}.md"
        fpath = mem_dir / fname
        meta: dict[str, Any] = {
            "id": uid,
            "title": card_title,
            "type": card_type or "learning",
            "tags": tag_list,
            "status": "stable",
            "created_at": now,
            "updated_at": now,
            "source_session": source_session.strip(),
            "source_ref": clean_ref,
        }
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
        if doc is not None:
            upsert_document(conn, doc)
        conn.commit()
        return {
            "id": doc.doc_id if doc else f"mem:{origin}:{uid}",
            "card_id": uid,
            "origin": origin,
            "path": str(fpath),
            "title": card_title,
            "tags": tag_list,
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
    apply: bool = False,
    verified: bool = True,
    cwd: Path | None = None,
) -> dict[str, Any]:
    """Supersede an existing card with either an existing card ID or inline new content."""
    if not by_id and not (new_content and new_content.strip()):
        raise ValueError("Provide either --by <replacement_id> or new replacement content.")

    with file_lock(cfg.sync_lock_path):
        conn = connect_rw(cfg.db_path)
        try:
            old_row = resolve_document(conn, old_id)
            if old_row is None:
                raise LookupError(f"Card not found: {old_id}")
            if str(old_row["scope"]) != "memory":
                raise ValueError(f"Refusing to supersede non-memory doc: {old_row['doc_id']}")

            old_path = Path(str(old_row["path"]))
            if old_path.is_symlink() or not old_path.is_file():
                raise ValueError(f"Unsafe or missing card file: {old_path}")

            new_card_info: dict[str, Any] | None = None
            target_card_id: str
            target_doc_id: str

            if by_id:
                new_row = resolve_document(conn, by_id)
                if new_row is None:
                    raise LookupError(f"Replacement card not found: {by_id}")
                if str(new_row["doc_id"]) == str(old_row["doc_id"]):
                    raise ValueError("Cannot supersede a card with itself.")
                target_card_id = str(new_row["card_id"] or new_row["doc_id"])
                target_doc_id = str(new_row["doc_id"])
            else:
                target_card_id = "<new-card-id>"
                target_doc_id = "<new-card-id>"

            raw_bytes = old_path.read_bytes()
            expected_sha = sha256_bytes(raw_bytes)
            old_text = raw_bytes.decode("utf-8")
            meta, body = parse_frontmatter(old_text)

            if apply and new_content and not by_id:
                old_tags = meta.get("tags") or []
                merged_tags = normalize_tags(tags) if tags else normalize_tags(old_tags)
                is_local = str(old_row["origin"]) == "project"
                proj_cwd = Path(str(old_row["project_root"])) if is_local and old_row["project_root"] else cwd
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

            allowed_root = _allowed_root_for_row(cfg, old_row)
            atomic_write_text(
                old_path,
                new_text,
                expected_sha256=expected_sha,
                allowed_root=allowed_root,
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
        allowed_root = _allowed_root_for_row(cfg, row).resolve()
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


def _is_inside_project(raw_ref: str, project_root: Path) -> bool:
    try:
        ref_path = Path(raw_ref).expanduser()
        return ref_path.is_absolute() and ref_path.resolve().is_relative_to(project_root.resolve())
    except (OSError, ValueError):
        return False


def verify_card(
    cfg: RotlessConfig,
    id_or_prefix: str,
    *,
    stale_after: str = "",
    extend_days: int | None = None,
    clear_stale: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Refresh verified_at/updated_at via CAS while guarding expired stale_after."""
    clean_stale = stale_after.strip()
    opt_count = sum(bool(x) for x in (clean_stale, extend_days is not None, clear_stale))
    if opt_count > 1:
        raise ValueError("Specify at most one of --stale-after, --extend, or --clear-stale.")

    ref_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    now_iso = ref_now.strftime("%Y-%m-%dT%H:%M:%SZ")
    if clean_stale:
        parsed_stale = parse_iso_datetime(clean_stale)
        if parsed_stale is None:
            raise ValueError(f"Invalid --stale-after date/timestamp: {clean_stale}")
        if parsed_stale <= ref_now:
            raise ValueError("--stale-after must be in the future.")
    if extend_days is not None and extend_days < 1:
        raise ValueError("--extend must be >= 1 day.")

    with file_lock(cfg.sync_lock_path):
        conn = connect_rw(cfg.db_path)
        try:
            row = resolve_document(conn, id_or_prefix)
            if row is None:
                raise LookupError(f"Card not found: {id_or_prefix}")
            if str(row["scope"]) != "memory":
                raise ValueError(f"Refusing to verify non-memory document: {row['doc_id']}")
            fpath = Path(str(row["path"]))
            if fpath.is_symlink() or not fpath.is_file():
                raise ValueError(f"Unsafe or missing card file: {fpath}")

            raw_bytes = fpath.read_bytes()
            expected_sha = sha256_bytes(raw_bytes)
            meta, body = parse_frontmatter(raw_bytes.decode("utf-8"))
            status = str(meta.get("status") or row["status"] or "stable").strip().lower()
            if status in DEMOTED_STATUSES:
                raise ValueError(f"Refusing to verify {status} card: {row['doc_id']}")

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
                allowed_root=_allowed_root_for_row(cfg, row),
            )
            doc = load_memory_file(
                fpath,
                cfg,
                origin=str(row["origin"]),
                project_root=str(row["project_root"]),
                repo_key=str(row["repo_key"]),
            )
            if doc is not None:
                upsert_document(conn, doc)
            conn.commit()
            return {
                "doc_id": str(row["doc_id"]),
                "card_id": str(row["card_id"]),
                "path": str(fpath),
                "verified_at": now_iso,
                "stale_after": str(meta.get("stale_after") or ""),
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
    if old_path.is_symlink() or not old_path.is_file():
        raise ValueError(f"Unsafe or missing card file: {old_path}")
    if not cfg.memories_dir.exists() or cfg.memories_dir.is_symlink():
        raise OSError(f"Unsafe global memories directory: {cfg.memories_dir}")
    if not old_path.resolve(strict=True).is_relative_to(cfg.memories_dir.resolve(strict=True)):
        raise OSError(f"Refusing to promote file outside global vault: {old_path}")

    raw_bytes = old_path.read_bytes()
    meta, body = parse_frontmatter(raw_bytes.decode("utf-8"))
    status = str(meta.get("status") or old_row["status"] or "stable").strip().lower()
    if status in DEMOTED_STATUSES:
        raise ValueError(f"Refusing to promote {status} card: {old_row['doc_id']}")

    raw_title = str(meta.get("title") or derive_title(body))
    raw_ref = str(meta.get("source_ref") or "").strip()
    unsafe_ref = bool(raw_ref and contains_local_abs_path(raw_ref) and not _is_inside_project(raw_ref, project_root))
    if not allow_redacted and (
        contains_secret(body)
        or contains_secret(raw_title)
        or contains_local_abs_path(body)
        or contains_local_abs_path(raw_title)
        or unsafe_ref
    ):
        raise ValueError(
            "Refusing promote: detected unredacted secret or workstation-specific path. "
            "Sanitize the card or pass --allow-redacted."
        )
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

            clean_body = strip_invisible_unicode(redact_secrets(body)).strip()
            if not clean_body:
                raise ValueError("Memory content is empty after sanitization.")
            raw_title = str(meta.get("title") or derive_title(clean_body))
            clean_title = strip_invisible_unicode(redact_secrets(raw_title)).strip() or derive_title(clean_body)
            clean_ref = _relativize_ref(str(meta.get("source_ref") or ""), project_root)

            proj_tag_lower = f"project:{repo_name}".lower()
            new_tags = [t for t in normalize_tags(meta.get("tags") or []) if t.lower() != proj_tag_lower]
            if not new_tags:
                new_tags = ["memory"]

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

            promoted_meta: dict[str, Any] = {k: v for k, v in meta.items() if k != "superseded_by"}
            promoted_meta.update(
                {
                    "id": new_card_id,
                    "title": clean_title,
                    "type": str(meta.get("type") or "learning"),
                    "tags": new_tags,
                    "status": "stable",
                    "created_at": str(meta.get("created_at") or now),
                    "updated_at": now,
                    "source_session": str(meta.get("source_session") or ""),
                    "source_ref": clean_ref,
                }
            )
            if str(meta.get("stale_after") or "").strip():
                promoted_meta["stale_after"] = str(meta["stale_after"]).strip()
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
