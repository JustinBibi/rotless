"""Tier 2 experimental read-only session adapters for OpenCode, OpenClaw, and Hermes."""

from __future__ import annotations

import glob
import json
import os
import sqlite3
from pathlib import Path
from typing import Any

from ..models import SessionSummary, Turn
from .base import (
    clean_preview,
    extract_block_parts,
    fmt_ts,
    fts_quote,
    iter_jsonl,
    open_ro_db,
    parse_ts,
    safe_mtime,
    strip_openclaw_meta,
    summarize_tool_args,
    user_home,
)

SOURCES = ("opencode", "openclaw", "hermes")


# --- Hermes (~/.hermes/state.db) -------------------------------------------


def _hermes_db(home: Path | None = None) -> Path:
    return user_home(home) / ".hermes" / "state.db"


def _hermes_row_to_summary(row: tuple[Any, ...], db_path: str) -> SessionSummary:
    return SessionSummary(
        source="hermes",
        session_id=str(row[0]),
        title=str(row[1] or "(untitled)"),
        updated_ts=parse_ts(row[4]),
        cwd=str(row[5] or ""),
        extra=f"{row[2] or '-'} · {row[3] or '-'} · {row[6] or 0} msgs",
        locator=db_path,
    )


def hermes_list(limit: int, home: Path | None = None) -> list[SessionSummary]:
    dbp = _hermes_db(home)
    conn = open_ro_db(dbp)
    if not conn:
        return []
    try:
        rows = conn.execute(
            "SELECT id, title, source, model, COALESCE(ended_at, started_at) AS ts, cwd, message_count "
            "FROM sessions ORDER BY ts DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [_hermes_row_to_summary(r, str(dbp)) for r in rows]
    finally:
        conn.close()


def hermes_search(query: str, limit: int, home: Path | None = None) -> list[SessionSummary]:
    dbp = _hermes_db(home)
    conn = open_ro_db(dbp)
    if not conn:
        return []
    try:
        ids: list[str] = []
        like_q = f"%{query}%"
        for (sid,) in conn.execute(
            "SELECT id FROM sessions WHERE title LIKE ? OR id LIKE ? ORDER BY COALESCE(ended_at, started_at) DESC LIMIT ?",
            (like_q, like_q, limit),
        ):
            ids.append(str(sid))
        try:
            if len(query) >= 3:
                fts_sql = (
                    "SELECT DISTINCT m.session_id FROM messages_fts_trigram f "
                    "JOIN messages m ON m.id = f.rowid WHERE messages_fts_trigram MATCH ? LIMIT ?"
                )
            else:
                fts_sql = (
                    "SELECT DISTINCT m.session_id FROM messages_fts f "
                    "JOIN messages m ON m.id = f.rowid WHERE messages_fts MATCH ? LIMIT ?"
                )
            for (sid,) in conn.execute(fts_sql, (fts_quote(query), limit * 2)):
                if str(sid) not in ids:
                    ids.append(str(sid))
        except sqlite3.Error:
            for (sid,) in conn.execute(
                "SELECT DISTINCT session_id FROM messages WHERE content LIKE ? LIMIT ?",
                (like_q, limit),
            ):
                if str(sid) not in ids:
                    ids.append(str(sid))

        results: list[SessionSummary] = []
        for sid in ids[:limit]:
            row = conn.execute(
                "SELECT id, title, source, model, COALESCE(ended_at, started_at) AS ts, cwd, message_count "
                "FROM sessions WHERE id = ?",
                (sid,),
            ).fetchone()
            if row:
                results.append(_hermes_row_to_summary(row, str(dbp)))
        return sorted(results, key=lambda s: s.updated_ts, reverse=True)[:limit]
    finally:
        conn.close()


def hermes_find(target: str, home: Path | None = None) -> list[SessionSummary]:
    dbp = _hermes_db(home)
    conn = open_ro_db(dbp)
    if not conn:
        return []
    try:
        rows = conn.execute(
            "SELECT id, title, source, model, COALESCE(ended_at, started_at) AS ts, cwd, message_count "
            "FROM sessions WHERE id = ?",
            (target,),
        ).fetchall()
        if not rows and len(target) >= 6:
            rows = conn.execute(
                "SELECT id, title, source, model, COALESCE(ended_at, started_at) AS ts, cwd, message_count "
                "FROM sessions WHERE id LIKE ? ORDER BY ts DESC LIMIT 15",
                (f"%{target}%",),
            ).fetchall()
        return [_hermes_row_to_summary(r, str(dbp)) for r in rows]
    finally:
        conn.close()


def hermes_load(summary: SessionSummary) -> list[Turn]:
    conn = open_ro_db(summary.locator)
    if not conn:
        return []
    try:
        rows = conn.execute(
            "SELECT role, content, tool_name, tool_calls, timestamp FROM messages WHERE session_id = ? ORDER BY id ASC",
            (summary.session_id,),
        ).fetchall()
        turns: list[Turn] = []
        for role, content, tool_name, tool_calls_raw, ts in rows:
            if role == "session_meta" and not (content or "").strip():
                continue
            tools: list[str] = []
            if tool_calls_raw:
                try:
                    tc_list = json.loads(tool_calls_raw)
                    for tc in tc_list if isinstance(tc_list, list) else []:
                        fn = tc.get("function", {}) if isinstance(tc, dict) else {}
                        name = fn.get("name") or tc.get("name") or "tool"
                        arg = summarize_tool_args(fn.get("arguments") or tc.get("arguments"))
                        tools.append(f"tool:{name}({arg})" if arg else f"tool:{name}")
                except ValueError:
                    pass
            norm_role = "tool" if role == "tool" else ("user" if role == "user" else "assistant")
            text = (content or "").strip()
            if norm_role == "tool":
                label = f"tool:{tool_name or 'output'}"
                turns.append(Turn(len(turns) + 1, fmt_ts(parse_ts(ts)), "tool", text, [f"{label} {clean_preview(text, 120)}"]))
            elif text or tools:
                turns.append(Turn(len(turns) + 1, fmt_ts(parse_ts(ts)), norm_role, text, tools))
        return turns
    finally:
        conn.close()


# --- OpenClaw (~/.openclaw/agents/*/sessions/*.jsonl) -----------------------


def _openclaw_files(home: Path | None = None) -> list[str]:
    pattern = str(user_home(home) / ".openclaw" / "agents" / "*" / "sessions" / "*.jsonl")
    return sorted(glob.glob(pattern), key=safe_mtime, reverse=True)


def _openclaw_summarize(path: str) -> SessionSummary | None:
    sid = os.path.splitext(os.path.basename(path))[0]
    cwd = ""
    title = ""
    msg_count = 0
    for obj in iter_jsonl(path):
        otype = obj.get("type")
        if otype == "session":
            sid = str(obj.get("id") or sid)
            cwd = str(obj.get("cwd") or cwd)
        elif otype == "message":
            msg = obj.get("message") or {}
            role = msg.get("role", "")
            if role in ("user", "assistant"):
                msg_count += 1
            if not title and role == "user":
                text, _, _ = extract_block_parts(msg.get("content"))
                text = strip_openclaw_meta(text)
                if text:
                    title = clean_preview(text, 80)
    if msg_count == 0:
        return None
    return SessionSummary("openclaw", sid, title or "(untitled)", safe_mtime(path), cwd, f"{msg_count} msgs", path)


def openclaw_list(limit: int, home: Path | None = None) -> list[SessionSummary]:
    files = _openclaw_files(home)
    return [s for p in files[: limit * 2] if (s := _openclaw_summarize(p)) is not None][:limit]


def openclaw_search(query: str, limit: int, home: Path | None = None) -> list[SessionSummary]:
    q_low = query.lower()
    out: list[SessionSummary] = []
    for path in _openclaw_files(home):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                if q_low in fh.read().lower():
                    if s := _openclaw_summarize(path):
                        out.append(s)
        except OSError:
            continue
        if len(out) >= limit:
            break
    return out


def openclaw_find(target: str, home: Path | None = None) -> list[SessionSummary]:
    files = _openclaw_files(home)
    exact = [p for p in files if os.path.splitext(os.path.basename(p))[0] == target]
    if exact:
        return [s for p in exact if (s := _openclaw_summarize(p)) is not None]
    if len(target) < 6:
        return []
    sub = [p for p in files if target in os.path.splitext(os.path.basename(p))[0]][:15]
    return [s for p in sub if (s := _openclaw_summarize(p)) is not None]


def openclaw_load(summary: SessionSummary) -> list[Turn]:
    turns: list[Turn] = []
    for obj in iter_jsonl(summary.locator):
        if obj.get("type") != "message":
            continue
        msg = obj.get("message") or {}
        role = msg.get("role", "")
        ts = fmt_ts(parse_ts(obj.get("timestamp")))
        text, tools, tool_outs = extract_block_parts(msg.get("content"))
        if role == "user":
            text = strip_openclaw_meta(text)
            if text:
                turns.append(Turn(len(turns) + 1, ts, "user", text))
        elif role == "assistant" and (text or tools):
            turns.append(Turn(len(turns) + 1, ts, "assistant", text, tools))
        elif role in ("toolResult", "tool"):
            joined = text or "\n".join(tool_outs)
            if joined.strip():
                turns.append(Turn(len(turns) + 1, ts, "tool", joined.strip(), [f"tool:result {clean_preview(joined, 120)}"]))
    return turns


# --- OpenCode ($XDG_DATA_HOME/opencode/opencode.db) -------------------------


def _opencode_db(home: Path | None = None) -> Path:
    if home is not None:
        return home / ".local" / "share" / "opencode" / "opencode.db"
    xdg_data = os.environ.get("XDG_DATA_HOME", "").strip()
    base = Path(xdg_data).expanduser() if xdg_data else (Path.home() / ".local" / "share")
    return base / "opencode" / "opencode.db"


def opencode_list(limit: int, home: Path | None = None) -> list[SessionSummary]:
    dbp = _opencode_db(home)
    conn = open_ro_db(dbp)
    if not conn:
        return []
    try:
        rows = conn.execute(
            "SELECT id, title, directory, time_updated, model FROM session ORDER BY time_updated DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [
            SessionSummary("opencode", str(r[0]), str(r[1] or "(untitled)"), parse_ts(r[3]), str(r[2] or ""), str(r[4] or ""), str(dbp))
            for r in rows
        ]
    finally:
        conn.close()


def opencode_search(query: str, limit: int, home: Path | None = None) -> list[SessionSummary]:
    dbp = _opencode_db(home)
    conn = open_ro_db(dbp)
    if not conn:
        return []
    try:
        like_q = f"%{query}%"
        rows = conn.execute(
            "SELECT DISTINCT s.id, s.title, s.directory, s.time_updated, s.model "
            "FROM session s LEFT JOIN part p ON p.session_id = s.id "
            "WHERE s.title LIKE ? OR s.id LIKE ? OR p.data LIKE ? "
            "ORDER BY s.time_updated DESC LIMIT ?",
            (like_q, like_q, like_q, limit),
        ).fetchall()
        return [
            SessionSummary("opencode", str(r[0]), str(r[1] or "(untitled)"), parse_ts(r[3]), str(r[2] or ""), str(r[4] or ""), str(dbp))
            for r in rows
        ]
    finally:
        conn.close()


def opencode_find(target: str, home: Path | None = None) -> list[SessionSummary]:
    dbp = _opencode_db(home)
    conn = open_ro_db(dbp)
    if not conn:
        return []
    try:
        rows = conn.execute(
            "SELECT id, title, directory, time_updated, model FROM session WHERE id = ?",
            (target,),
        ).fetchall()
        if not rows and len(target) >= 6:
            rows = conn.execute(
                "SELECT id, title, directory, time_updated, model FROM session WHERE id LIKE ? ORDER BY time_updated DESC LIMIT 15",
                (f"%{target}%",),
            ).fetchall()
        return [
            SessionSummary("opencode", str(r[0]), str(r[1] or "(untitled)"), parse_ts(r[3]), str(r[2] or ""), str(r[4] or ""), str(dbp))
            for r in rows
        ]
    finally:
        conn.close()


def opencode_load(summary: SessionSummary) -> list[Turn]:
    conn = open_ro_db(summary.locator)
    if not conn:
        return []
    try:
        msgs = conn.execute(
            "SELECT id, time_created, data FROM message WHERE session_id = ? ORDER BY time_created ASC",
            (summary.session_id,),
        ).fetchall()
        parts_by_msg: dict[str, list[dict[str, Any]]] = {}
        for mid, pdata in conn.execute(
            "SELECT message_id, data FROM part WHERE session_id = ? ORDER BY time_created ASC",
            (summary.session_id,),
        ):
            try:
                parts_by_msg.setdefault(str(mid), []).append(json.loads(pdata))
            except ValueError:
                continue
        turns: list[Turn] = []
        for mid, m_ts, mdata in msgs:
            try:
                mobj = json.loads(mdata)
            except ValueError:
                continue
            role = "user" if mobj.get("role") == "user" else "assistant"
            texts: list[str] = []
            tools: list[str] = []
            for p in parts_by_msg.get(str(mid), []):
                ptype = p.get("type", "")
                if ptype == "text" and p.get("text"):
                    texts.append(str(p["text"]))
                elif ptype == "tool":
                    tname = p.get("tool") or p.get("name") or "tool"
                    state = p.get("state") or {}
                    arg = summarize_tool_args(state.get("input") or p.get("input"))
                    tools.append(f"tool:{tname}({arg})" if arg else f"tool:{tname}")
            joined = "\n".join(texts).strip()
            if joined or tools:
                turns.append(Turn(len(turns) + 1, fmt_ts(parse_ts(m_ts)), role, joined, tools))
        return turns
    finally:
        conn.close()
