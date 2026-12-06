"""Read-only session adapter for Antigravity and Antigravity CLI."""

from __future__ import annotations

import glob
import json
import os
import sqlite3
from pathlib import Path

from ..models import SessionSummary, Turn
from .base import (
    USER_REQ_RE,
    clean_preview,
    fmt_ts,
    fts_quote,
    iter_jsonl,
    open_ro_db,
    parse_ts,
    safe_mtime,
    summarize_tool_args,
    user_home,
)

SOURCES = ("antigravity", "antigravity-cli")


def _agy_root(source: str, home: Path | None = None) -> Path:
    base = user_home(home) / ".gemini"
    return base / ("antigravity-cli" if source == "antigravity-cli" else "antigravity")


def _parse_workspace(raw: str) -> str:
    if not raw:
        return ""
    try:
        data = json.loads(raw)
        if isinstance(data, list) and data:
            return str(data[0]).replace("file://", "")
    except ValueError:
        pass
    return raw.replace("file://", "")


def _transcript_path(root: Path, cid: str) -> Path:
    return root / "brain" / cid / ".system_generated" / "logs" / "transcript.jsonl"


def _peek_title(tpath: Path) -> str:
    for obj in iter_jsonl(tpath):
        if obj.get("type") == "USER_INPUT":
            raw = str(obj.get("content") or "")
            m = USER_REQ_RE.search(raw)
            return clean_preview(m.group(1) if m else raw, 80) or "(untitled)"
    return "(untitled)"


def list_sessions(source: str, limit: int, home: Path | None = None) -> list[SessionSummary]:
    root = _agy_root(source, home)
    dbp = root / "conversation_summaries.db"
    seen: dict[str, SessionSummary] = {}
    conn = open_ro_db(dbp)
    if conn:
        try:
            rows = conn.execute(
                "SELECT conversation_id, title, last_modified_time, workspace_uris, step_count "
                "FROM conversation_summaries WHERE last_modified_time NOT LIKE '0001-%' "
                "ORDER BY last_modified_time DESC LIMIT ?",
                (limit * 2,),
            ).fetchall()
            for cid, title, lmt, ws, steps in rows:
                tpath = _transcript_path(root, str(cid))
                if not tpath.is_file():
                    continue
                seen[str(cid)] = SessionSummary(
                    source=source,
                    session_id=str(cid),
                    title=str(title or "(untitled)"),
                    updated_ts=parse_ts(lmt),
                    cwd=_parse_workspace(str(ws or "")),
                    extra=f"{steps or 0} steps",
                    locator=str(tpath),
                )
        finally:
            conn.close()

    pattern = str(root / "brain" / "*" / ".system_generated" / "logs" / "transcript.jsonl")
    for tpath_str in glob.glob(pattern):
        tpath = Path(tpath_str)
        cid = tpath.parts[-4]
        if cid not in seen:
            seen[cid] = SessionSummary(
                source=source,
                session_id=cid,
                title=_peek_title(tpath),
                updated_ts=safe_mtime(tpath),
                locator=tpath_str,
            )
    return sorted(seen.values(), key=lambda s: s.updated_ts, reverse=True)[:limit]


def search_sessions(source: str, query: str, limit: int, home: Path | None = None) -> list[SessionSummary]:
    root = _agy_root(source, home)
    conn = open_ro_db(root / "conversation_summaries.db")
    if not conn:
        return []
    try:
        ids: list[str] = []
        for (cid,) in conn.execute(
            "SELECT conversation_id FROM conversation_summaries WHERE title LIKE ? ORDER BY last_modified_time DESC LIMIT ?",
            (f"%{query}%", limit),
        ):
            ids.append(str(cid))
        try:
            for (cid,) in conn.execute(
                "SELECT DISTINCT conversation_id FROM conversations_fts WHERE conversations_fts MATCH ? LIMIT ?",
                (fts_quote(query), limit * 2),
            ):
                if str(cid) not in ids:
                    ids.append(str(cid))
        except sqlite3.Error:
            pass
        results: list[SessionSummary] = []
        for cid in ids:
            tpath = _transcript_path(root, cid)
            if not tpath.is_file():
                continue
            row = conn.execute(
                "SELECT title, last_modified_time, workspace_uris, step_count FROM conversation_summaries WHERE conversation_id = ?",
                (cid,),
            ).fetchone()
            title, lmt, ws, steps = row if row else ("", "", "", 0)
            results.append(
                SessionSummary(
                    source=source,
                    session_id=cid,
                    title=str(title or _peek_title(tpath)),
                    updated_ts=parse_ts(lmt) or safe_mtime(tpath),
                    cwd=_parse_workspace(str(ws or "")),
                    extra=f"{steps or 0} steps",
                    locator=str(tpath),
                )
            )
        return sorted(results, key=lambda s: s.updated_ts, reverse=True)[:limit]
    finally:
        conn.close()


def find_sessions(source: str, target: str, home: Path | None = None) -> list[SessionSummary]:
    root = _agy_root(source, home)
    brain_dir = root / "brain"
    if not brain_dir.is_dir():
        return []
    matches: list[str] = []
    if _transcript_path(root, target).is_file():
        matches = [target]
    elif len(target) >= 6:
        for name in os.listdir(brain_dir):
            if target in name and _transcript_path(root, name).is_file():
                matches.append(name)
    if not matches:
        return []
    conn = open_ro_db(root / "conversation_summaries.db")
    results: list[SessionSummary] = []
    try:
        for cid in matches[:15]:
            tpath = _transcript_path(root, cid)
            row = None
            if conn:
                row = conn.execute(
                    "SELECT title, last_modified_time, workspace_uris, step_count FROM conversation_summaries WHERE conversation_id = ?",
                    (cid,),
                ).fetchone()
            title, lmt, ws, steps = row if row else ("", "", "", 0)
            results.append(
                SessionSummary(
                    source=source,
                    session_id=cid,
                    title=str(title or _peek_title(tpath)),
                    updated_ts=parse_ts(lmt) or safe_mtime(tpath),
                    cwd=_parse_workspace(str(ws or "")),
                    extra=f"{steps or 0} steps",
                    locator=str(tpath),
                )
            )
        return results
    finally:
        if conn:
            conn.close()


def load_turns(summary: SessionSummary) -> list[Turn]:
    turns: list[Turn] = []
    for obj in iter_jsonl(summary.locator):
        stype = obj.get("type", "")
        ts = fmt_ts(parse_ts(obj.get("created_at")))
        if stype == "USER_INPUT":
            raw = str(obj.get("content") or "")
            m = USER_REQ_RE.search(raw)
            text = (m.group(1) if m else raw).strip()
            if text:
                turns.append(Turn(len(turns) + 1, ts, "user", text))
        elif stype == "PLANNER_RESPONSE":
            text = str(obj.get("content") or "").strip()
            tools: list[str] = []
            for tc in obj.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    continue
                name = tc.get("name") or "tool"
                arg = summarize_tool_args(tc.get("arguments") or tc.get("args"))
                tools.append(f"tool:{name}({arg})" if arg else f"tool:{name}")
            if text or tools:
                turns.append(Turn(len(turns) + 1, ts, "assistant", text, tools))
        elif stype == "GENERIC":
            text = str(obj.get("content") or "").strip()
            if text:
                turns.append(Turn(len(turns) + 1, ts, "tool", text, [f"tool:output {clean_preview(text, 120)}"]))
    return turns
