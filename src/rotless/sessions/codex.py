"""Read-only session adapter for Codex JSONL transcripts."""

from __future__ import annotations

import glob
import os
from pathlib import Path

from ..models import SessionSummary, Turn
from .base import clean_preview, extract_block_parts, fmt_ts, iter_jsonl, parse_ts, safe_mtime, user_home

SOURCE = "codex"


def _codex_files(home: Path | None = None) -> list[str]:
    pattern = str(user_home(home) / ".codex" / "sessions" / "**" / "*.jsonl")
    return sorted(glob.glob(pattern, recursive=True), key=safe_mtime, reverse=True)


def _summarize_file(path: str) -> SessionSummary | None:
    sid = os.path.splitext(os.path.basename(path))[0]
    cwd = ""
    title = ""
    msg_count = 0
    for obj in iter_jsonl(path):
        otype = obj.get("type")
        payload = obj.get("payload") or {}
        if otype == "session_meta":
            sid = str(payload.get("id") or sid)
            cwd = str(payload.get("cwd") or cwd)
        elif otype == "response_item" and payload.get("type") == "message":
            role = payload.get("role")
            if role in ("user", "assistant"):
                msg_count += 1
            if not title and role == "user":
                text, _, _ = extract_block_parts(payload.get("content"))
                if text:
                    title = clean_preview(text, 80)
    if msg_count == 0:
        return None
    return SessionSummary(
        source=SOURCE,
        session_id=sid,
        title=title or "(untitled)",
        updated_ts=safe_mtime(path),
        cwd=cwd,
        extra=f"{msg_count} msgs",
        locator=path,
    )


def list_sessions(limit: int, home: Path | None = None) -> list[SessionSummary]:
    files = _codex_files(home)
    return [s for p in files[: limit * 2] if (s := _summarize_file(p)) is not None][:limit]


def search_sessions(query: str, limit: int, home: Path | None = None) -> list[SessionSummary]:
    q_low = query.lower()
    out: list[SessionSummary] = []
    for path in _codex_files(home):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                if q_low in fh.read().lower():
                    summary = _summarize_file(path)
                    if summary:
                        out.append(summary)
        except OSError:
            continue
        if len(out) >= limit:
            break
    return out


def find_sessions(target: str, home: Path | None = None) -> list[SessionSummary]:
    files = _codex_files(home)
    hits = [
        p
        for p in files
        if target == os.path.splitext(os.path.basename(p))[0] or (len(target) >= 6 and target in p)
    ]
    return [s for p in hits[:15] if (s := _summarize_file(p)) is not None]


def load_turns(summary: SessionSummary) -> list[Turn]:
    turns: list[Turn] = []
    for obj in iter_jsonl(summary.locator):
        if obj.get("type") != "response_item":
            continue
        payload = obj.get("payload") or {}
        if payload.get("type") != "message":
            continue
        role = payload.get("role")
        if role not in ("user", "assistant"):
            continue
        text, tools, _ = extract_block_parts(payload.get("content"))
        if text or tools:
            turns.append(Turn(len(turns) + 1, fmt_ts(parse_ts(obj.get("timestamp"))), role, text, tools))
    return turns
