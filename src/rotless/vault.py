"""Single write entrypoint for memory cards (add, supersede, delete) with instant SQLite upsert."""

from __future__ import annotations

import difflib
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import RotlessConfig, ensure_private_dir
from .fs_atomic import atomic_write_text, file_lock, find_git_context, sha256_bytes, sha256_text
from .sources import load_memory_file
from .store import connect_rw, delete_document, find_similar_memories, resolve_document, trust_project, upsert_document
from .text_utils import (
    contains_local_abs_path,
    contains_secret,
    derive_title,
    format_frontmatter,
    normalize_tags,
    parse_frontmatter,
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
        if not allow_redacted and (
            contains_secret(raw_content)
            or contains_local_abs_path(raw_content)
            or contains_local_abs_path(source_ref)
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
