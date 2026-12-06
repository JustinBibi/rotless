"""Read-only session adapter for Claude Code JSONL transcripts."""

from __future__ import annotations

import glob
import os
from pathlib import Path

from ..models import SessionSummary, Turn
from .base import clean_preview, extract_block_parts, fmt_ts, iter_jsonl, parse_ts, safe_mtime, user_home

SOURCE = "claude-code"


def _claude_files(include_subagents: bool = False, home: Path | None = None) -> list[str]:
    root = user_home(home) / ".claude" / "projects"
    if not root.is_dir():
        return []
    files = glob.glob(str(root / "*" / "*.jsonl"))
    if include_subagents:
        files.extend(glob.glob(str(root / "*" / "*" / "subagents" / "*.jsonl")))
    return sorted(files, key=safe_mtime, reverse=True)


def _summarize_file(path: str) -> SessionSummary | None:
    sid = os.path.splitext(os.path.basename(path))[0]
    cwd = ""
    title = ""
    msg_count = 0
    for obj in iter_jsonl(path):
        if not cwd and obj.get("cwd"):
            cwd = str(obj["cwd"])
        if obj.get("sessionId") and not sid.startswith("agent-"):
            sid = str(obj["sessionId"])
        otype = obj.get("type")
        if otype in ("user", "assistant"):
            msg_count += 1
        if not title and otype == "user":
            msg = obj.get("message") or {}
            text, _, _ = extract_block_parts(msg.get("content"))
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
    out: list[SessionSummary] = []
    for path in _claude_files(include_subagents=False, home=home)[: limit * 2]:
        summary = _summarize_file(path)
        if summary:
            out.append(summary)
        if len(out) >= limit:
            break
    return out


def search_sessions(query: str, limit: int, home: Path | None = None) -> list[SessionSummary]:
    q_low = query.lower()
    out: list[SessionSummary] = []
    for path in _claude_files(include_subagents=False, home=home):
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
    exact_hits: list[str] = []
    sub_hits: list[str] = []
    for include_sub in (False, True):
        for path in _claude_files(include_subagents=include_sub, home=home):
            base = os.path.splitext(os.path.basename(path))[0]
            if base == target:
                exact_hits.append(path)
            elif len(target) >= 6 and target in base:
                sub_hits.append(path)
        if exact_hits:
            break
    chosen = exact_hits or sub_hits[:15]
    return [s for p in chosen if (s := _summarize_file(p)) is not None]


def load_turns(summary: SessionSummary) -> list[Turn]:
    turns: list[Turn] = []
    for obj in iter_jsonl(summary.locator):
        otype = obj.get("type")
        if otype not in ("user", "assistant"):
            continue
        msg = obj.get("message") or {}
        text, tools, tool_outs = extract_block_parts(msg.get("content"))
        ts = fmt_ts(parse_ts(obj.get("timestamp")))
        if text or tools:
            turns.append(Turn(len(turns) + 1, ts, otype, text, tools))
        for tout in tool_outs:
            if tout.strip():
                turns.append(
                    Turn(len(turns) + 1, ts, "tool", tout.strip(), [f"tool:result {clean_preview(tout, 120)}"])
                )
    return turns
