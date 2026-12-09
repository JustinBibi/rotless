"""Corpus collectors for global/project memory vaults and read-only cross-agent sessions."""

from __future__ import annotations

import hashlib
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .anchors import normalize_anchors, normalize_priority
from .config import RotlessConfig
from .fs_atomic import resolve_project_memories_dir, safe_iter_markdown, sha256_text
from .models import ChunkSpec, DocSpec
from .text_utils import (
    chunk_text,
    derive_title,
    normalize_aliases,
    normalize_tags,
    parse_frontmatter,
    redact_secrets,
    strip_invisible_unicode,
)

MAX_SESSION_TURN_CHARS = 6000


def _iso_from_ts(ts: float) -> str:
    if ts <= 0:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_chunks(
    text: str,
    *,
    chunk_chars: int = 750,
    chunk_overlap: int = 120,
    turn_start: int | None = None,
    turn_end: int | None = None,
    timestamp: str = "",
    start_idx: int = 0,
) -> list[ChunkSpec]:
    """Split text into ChunkSpec items with SHA-256 content hashes."""
    specs: list[ChunkSpec] = []
    for offset, piece in enumerate(chunk_text(text, chunk_chars, chunk_overlap)):
        specs.append(
            ChunkSpec(
                chunk_idx=start_idx + offset,
                turn_start=turn_start,
                turn_end=turn_end,
                timestamp=timestamp,
                raw_text=piece,
                text_hash=sha256_text(piece),
            )
        )
    return specs


def load_memory_file(
    fpath: Path,
    cfg: RotlessConfig,
    *,
    origin: str = "global",
    project_root: str = "",
    repo_key: str = "",
) -> DocSpec | None:
    """Parse a single memory Markdown file into a normalized DocSpec."""
    if fpath.is_symlink():
        return None
    try:
        raw = fpath.read_text(encoding="utf-8")
        mtime = fpath.stat().st_mtime
    except OSError:
        return None

    meta, body = parse_frontmatter(raw)
    clean_body = strip_invisible_unicode(redact_secrets(body)).strip()
    if not clean_body:
        return None

    card_id = str(meta.get("id") or fpath.stem).strip()
    if origin == "project" and project_root:
        proj_hash = sha256_text(project_root)[:8]
        doc_id = f"mem:proj:{proj_hash}:{card_id}"
    else:
        doc_id = f"mem:global:{card_id}"

    raw_title = str(meta.get("title") or derive_title(clean_body, fpath.stem))
    title = strip_invisible_unicode(redact_secrets(raw_title)).strip()
    tags = normalize_tags(meta.get("tags") or [])
    if not tags:
        tags = ["memory"]
    aliases = normalize_aliases([redact_secrets(a) for a in normalize_aliases(meta.get("aliases") or [])])
    updated_at = str(meta.get("updated_at") or meta.get("created_at") or _iso_from_ts(mtime))
    status = str(meta.get("status") or "stable").strip().lower() or "stable"
    anchors = normalize_anchors(meta.get("anchors") or [])
    priority = normalize_priority(meta.get("priority"))

    return DocSpec(
        doc_id=doc_id,
        card_id=card_id,
        scope="memory",
        origin=origin,
        project_root=project_root,
        repo_key=repo_key,
        source=str(meta.get("type") or "memory"),
        title=title or fpath.stem,
        path=str(fpath),
        tags=tags,
        source_session=str(meta.get("source_session") or ""),
        source_ref=str(meta.get("source_ref") or ""),
        mtime=mtime,
        content_hash=sha256_text(raw),
        updated_at=updated_at,
        chunks=make_chunks(
            clean_body,
            chunk_chars=cfg.storage.chunk_chars,
            chunk_overlap=cfg.storage.chunk_overlap,
            timestamp=updated_at,
        ),
        status=status,
        superseded_by=str(meta.get("superseded_by") or "").strip(),
        stale_after=str(meta.get("stale_after") or "").strip(),
        verified_at=str(meta.get("verified_at") or "").strip(),
        anchors=anchors,
        priority=priority,
        aliases=aliases,
    )


def _scan_memory_dir(
    mem_dir: Path,
    cfg: RotlessConfig,
    existing: dict[str, tuple[str, float]],
    *,
    origin: str,
    project_root: str,
    repo_key: str,
    force: bool,
    max_files: int,
    max_bytes: int,
) -> tuple[list[DocSpec], set[str], int]:
    docs: list[DocSpec] = []
    active_ids: set[str] = set()
    skipped = 0
    for fpath in safe_iter_markdown(mem_dir, max_files=max_files, max_bytes=max_bytes):
        try:
            raw = fpath.read_text(encoding="utf-8")
        except OSError:
            continue
        meta, _ = parse_frontmatter(raw)
        card_id = str(meta.get("id") or fpath.stem).strip()
        if origin == "project" and project_root:
            doc_id = f"mem:proj:{sha256_text(project_root)[:8]}:{card_id}"
        else:
            doc_id = f"mem:global:{card_id}"
        active_ids.add(doc_id)
        chash = sha256_text(raw)
        old = existing.get(doc_id)
        if not force and old and old[0] == chash:
            skipped += 1
            continue
        doc = load_memory_file(
            fpath,
            cfg,
            origin=origin,
            project_root=project_root,
            repo_key=repo_key,
        )
        if doc is not None:
            docs.append(doc)
    return docs, active_ids, skipped


def collect_memories(
    cfg: RotlessConfig,
    existing: dict[str, tuple[str, float]],
    trusted_projects: list[dict[str, Any]],
    *,
    force: bool = False,
    warn: Callable[[str], None] | None = None,
) -> tuple[list[DocSpec], set[str], int, list[str]]:
    """Collect changed/new global and trusted project memories; report deleted projects."""
    all_docs: list[DocSpec] = []
    all_active: set[str] = set()
    total_skipped = 0
    missing_projects: list[str] = []

    if cfg.memories_dir.is_dir():
        g_docs, g_ids, g_skip = _scan_memory_dir(
            cfg.memories_dir,
            cfg,
            existing,
            origin="global",
            project_root="",
            repo_key="",
            force=force,
            max_files=2000,
            max_bytes=262144,
        )
        all_docs.extend(g_docs)
        all_active.update(g_ids)
        total_skipped += g_skip

    for proj in trusted_projects:
        proj_root_str = str(proj.get("project_root") or "")
        repo_key = str(proj.get("repo_key") or "")
        if not proj_root_str:
            continue
        proj_root = Path(proj_root_str)
        try:
            exists = proj_root.exists()
        except PermissionError as exc:
            if warn:
                warn(f"Skipping project {proj_root_str} due to permission error: {exc}")
            # Preserve existing project docs on transient permission failures.
            prefix = f"mem:proj:{sha256_text(proj_root_str)[:8]}:"
            all_active.update(did for did in existing if did.startswith(prefix))
            continue
        except OSError:
            exists = False

        if not exists:
            missing_projects.append(proj_root_str)
            continue

        mem_dir = resolve_project_memories_dir(proj_root)
        if mem_dir is None:
            continue
        p_docs, p_ids, p_skip = _scan_memory_dir(
            mem_dir,
            cfg,
            existing,
            origin="project",
            project_root=proj_root_str,
            repo_key=repo_key,
            force=force,
            max_files=200,
            max_bytes=65536,
        )
        all_docs.extend(p_docs)
        all_active.update(p_ids)
        total_skipped += p_skip

    return all_docs, all_active, total_skipped, missing_projects


def collect_protected_source_sessions(
    cfg: RotlessConfig,
    trusted_projects: list[dict[str, Any]],
) -> set[str]:
    """Return session keys referenced by global and trusted project memory cards."""
    protected: set[str] = set()
    dirs: list[Path] = []
    if cfg.memories_dir.is_dir():
        dirs.append(cfg.memories_dir)
    for proj in trusted_projects:
        root = str(proj.get("project_root") or "")
        if root:
            cand = resolve_project_memories_dir(Path(root))
            if cand is not None:
                dirs.append(cand)

    for mem_dir in dirs:
        for fpath in safe_iter_markdown(mem_dir, max_files=2000, max_bytes=262144):
            try:
                raw = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            meta, _ = parse_frontmatter(raw)
            ref = str(meta.get("source_session") or "").strip()
            if not ref:
                continue
            protected.add(ref)
            if ":" in ref:
                protected.add(ref.split(":", 1)[1].strip())
    return protected


def _pack_turns_into_chunks(turns: list[Any], cfg: RotlessConfig) -> list[ChunkSpec]:
    """Pack consecutive user/assistant turns into bounded chunks preserving turn bounds."""
    chunk_chars = cfg.storage.chunk_chars
    overlap = cfg.storage.chunk_overlap
    chunks: list[ChunkSpec] = []
    buf_lines: list[str] = []
    buf_len = 0
    t_start: int | None = None
    t_end: int | None = None
    t_ts = ""

    def flush_buf() -> None:
        nonlocal buf_lines, buf_len, t_start, t_end, t_ts
        if not buf_lines:
            return
        joined = "\n\n".join(buf_lines).strip()
        if joined:
            chunks.extend(
                make_chunks(
                    joined,
                    chunk_chars=chunk_chars,
                    chunk_overlap=overlap,
                    turn_start=t_start,
                    turn_end=t_end,
                    timestamp=t_ts,
                    start_idx=len(chunks),
                )
            )
        buf_lines, buf_len, t_start, t_end, t_ts = [], 0, None, None, ""

    for turn in turns:
        if getattr(turn, "role", "") not in ("user", "assistant"):
            continue
        cleaned = strip_invisible_unicode(redact_secrets(getattr(turn, "text", "") or "")).strip()
        if not cleaned:
            continue
        if len(cleaned) > MAX_SESSION_TURN_CHARS:
            cleaned = cleaned[:MAX_SESSION_TURN_CHARS] + "\n...[truncated]"
        entry = f"[{turn.index} | {turn.timestamp} | {turn.role}]\n{cleaned}"
        if len(entry) > chunk_chars:
            flush_buf()
            chunks.extend(
                make_chunks(
                    entry,
                    chunk_chars=chunk_chars,
                    chunk_overlap=overlap,
                    turn_start=turn.index,
                    turn_end=turn.index,
                    timestamp=turn.timestamp,
                    start_idx=len(chunks),
                )
            )
            continue
        if buf_len + len(entry) + 2 > chunk_chars and buf_lines:
            flush_buf()
        if t_start is None:
            t_start = turn.index
            t_ts = turn.timestamp
        t_end = turn.index
        buf_lines.append(entry)
        buf_len += len(entry) + 2
    flush_buf()
    return chunks


def collect_sessions(
    cfg: RotlessConfig,
    existing: dict[str, tuple[str, float]],
    protected_sessions: set[str],
    *,
    force: bool = False,
    warn: Callable[[str], None] | None = None,
) -> tuple[list[DocSpec], set[str], int]:
    """Collect changed/new cross-agent sessions via read-only sessions package."""
    from . import sessions  # Lazy import so memory-only paths stay lightweight.

    ttl_days = cfg.storage.session_ttl_days
    cutoff_ts = time.time() - ttl_days * 86400 if ttl_days > 0 else 0.0

    docs: list[DocSpec] = []
    active_ids: set[str] = set()
    skipped = 0

    for src in sessions.ALL_SOURCES:
        summaries = sessions.dispatch_list(src, limit=10000, warn=warn)
        for summary in summaries:
            session_key = f"{summary.source}:{summary.session_id}"
            is_protected = session_key in protected_sessions or summary.session_id in protected_sessions
            if cutoff_ts > 0 and not is_protected and summary.updated_ts > 0 and summary.updated_ts < cutoff_ts:
                continue
            doc_id = f"session:{summary.source}:{summary.session_id}"
            active_ids.add(doc_id)
            old = existing.get(doc_id)
            if not force and old and abs(old[1] - summary.updated_ts) < 1e-3:
                skipped += 1
                continue
            turns = sessions.dispatch_load(summary, warn=warn)
            chunks = _pack_turns_into_chunks(turns, cfg)
            if not chunks:
                continue
            raw_sig = f"{summary.title}|{len(chunks)}|{chunks[-1].text_hash}"
            chash = hashlib.sha256(raw_sig.encode("utf-8")).hexdigest()
            if not force and old and old[0] == chash:
                skipped += 1
                continue
            docs.append(
                DocSpec(
                    doc_id=doc_id,
                    card_id=summary.session_id,
                    scope="session",
                    origin="global",
                    project_root="",
                    repo_key="",
                    source=summary.source,
                    title=strip_invisible_unicode(summary.title or "(untitled)"),
                    path=summary.locator,
                    tags=[summary.source],
                    source_session=session_key,
                    source_ref=summary.cwd or summary.locator,
                    mtime=summary.updated_ts,
                    content_hash=chash,
                    updated_at=_iso_from_ts(summary.updated_ts),
                    chunks=chunks,
                )
            )
    return docs, active_ids, skipped
