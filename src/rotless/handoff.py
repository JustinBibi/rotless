"""Cross-agent session handoff formatting and hybrid summary rendering."""

from __future__ import annotations

import json
import sys
from collections import Counter
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .models import SessionSummary, Turn
from .sessions import ALL_SOURCES, dispatch_find, dispatch_list, dispatch_load, dispatch_search
from .sessions.base import PATH_RE, clean_preview, fmt_ts
from .text_utils import redact_secrets


def _warn(msg: str) -> None:
    print(f"[rotless] WARN: {msg}", file=sys.stderr)


def collect_paths_and_tools(turns: list[Turn]) -> tuple[list[str], Counter[str]]:
    """Extract unique referenced file paths and tool call frequency counts."""
    paths: list[str] = []
    seen_paths: set[str] = set()
    tool_counts: Counter[str] = Counter()
    for turn in turns:
        for tc in turn.tools:
            name = tc.split("(", 1)[0].split(" ", 1)[0]
            tool_counts[name] += 1
        for blob in (turn.text, *turn.tools):
            for match in PATH_RE.findall(blob):
                p = match.rstrip(".,:;'\"`)")
                if p not in seen_paths and len(p) > 4:
                    seen_paths.add(p)
                    paths.append(p)
    return paths[:20], tool_counts


def _maybe_redact(text: str, raw_mode: bool) -> str:
    return text if raw_mode else redact_secrets(text)


def _format_turn(turn: Turn, *, include_tools: bool, raw_mode: bool, per_msg_cap: int = 4000) -> list[str]:
    if turn.role == "tool" and not include_tools:
        return []
    lines = [f"#### [#{turn.index}] {turn.role.upper()} ({turn.timestamp})"]
    if turn.tools:
        for t in turn.tools[:8]:
            lines.append(f"- `{_maybe_redact(t, raw_mode)}`")
        if len(turn.tools) > 8:
            lines.append(f"- `... (+{len(turn.tools) - 8} more tool calls)`")
    if turn.text:
        body = _maybe_redact(turn.text, raw_mode)
        if len(body) > per_msg_cap:
            body = body[:per_msg_cap] + "\n...[truncated]"
        lines.append(body)
    lines.append("")
    return lines


def render_summary_table(items: list[SessionSummary]) -> str:
    """Format session summaries as a Markdown table."""
    lines = ["| Time | Source | Session ID | Title |", "| :--- | :--- | :--- | :--- |"]
    for item in items:
        title = clean_preview(item.title, 68).replace("|", "\\|")
        lines.append(f"| {fmt_ts(item.updated_ts)} | {item.source} | `{item.session_id}` | {title} |")
    return "\n".join(lines)


def render_session_markdown(
    summary: SessionSummary,
    turns: list[Turn],
    *,
    mode: str = "auto",
    tail: int = 8,
    turn_range: str = "",
    max_chars: int = 12000,
    include_tools: bool = False,
    raw_mode: bool = False,
) -> str:
    """Render a session in full, hybrid summary, or ranged drill-down Markdown."""
    ua_turns = [t for t in turns if t.role in ("user", "assistant")]
    times = [t.timestamp for t in turns if t.timestamp and t.timestamp != "-"]
    time_range = f"{times[0]} ~ {times[-1]}" if times else fmt_ts(summary.updated_ts)

    out: list[str] = [
        "### Session Metadata",
        f"- **Source**: `{summary.source}`",
        f"- **Session ID**: `{summary.session_id}`",
        f"- **Title**: {_maybe_redact(summary.title, raw_mode)}",
        f"- **Time**: {time_range}",
    ]
    if summary.cwd:
        out.append(f"- **CWD / Workspace**: `{summary.cwd}`")
    if summary.extra:
        out.append(f"- **Info**: {summary.extra}")
    out.append(f"- **Turns**: {len(ua_turns)} user/assistant ({len(turns)} total including tool steps)\n")

    if turn_range:
        start_s, end_s = turn_range.split(":", 1)
        start_i, end_i = max(1, int(start_s)), int(end_s)
        out.append(f"### Turns {start_i}..{end_i}\n")
        for t in turns:
            if start_i <= t.index <= end_i:
                out.extend(_format_turn(t, include_tools=True, raw_mode=raw_mode))
        return "\n".join(out)

    total_chars = sum(len(t.text) for t in ua_turns)
    is_short = mode == "full" or (mode == "auto" and total_chars <= max_chars and len(ua_turns) <= 24)
    if is_short:
        out.append("### Full Conversation\n")
        for t in turns:
            out.extend(_format_turn(t, include_tools=include_tools, raw_mode=raw_mode))
        return "\n".join(out)

    out.append("### All User Prompts\n")
    for t in ua_turns:
        if t.role == "user":
            out.append(f"- `[#{t.index} | {t.timestamp}]` {clean_preview(_maybe_redact(t.text, raw_mode), 220)}")
    out.append("")

    paths, tool_counts = collect_paths_and_tools(turns)
    out.append("### Key Files & Tool Activity\n")
    if tool_counts:
        top_tools = ", ".join(f"{k}×{v}" for k, v in tool_counts.most_common(10))
        out.append(f"- **Tool calls**: {top_tools}")
    if paths:
        out.append("- **Referenced paths**:")
        for p in paths:
            out.append(f"  - `{p}`")
    out.append("")

    tail_turns = ua_turns[-tail:] if tail > 0 else []
    out.append(f"### Recent Conversation (last {len(tail_turns)} user/assistant turns)\n")
    for t in tail_turns:
        out.extend(_format_turn(t, include_tools=include_tools, raw_mode=raw_mode))
    out.append("### Drill-down Command")
    out.append(f"`rotless handoff show {summary.session_id} --range 1:20 --include-tools`")
    return "\n".join(out)


def run_handoff_list(
    *,
    source: str = "all",
    limit: int = 20,
    as_json: bool = False,
    home: Path | None = None,
) -> int:
    """Handle `rotless handoff list`."""
    items = dispatch_list(source, limit=limit, home=home, warn=_warn)
    if as_json:
        print(json.dumps({"total": len(items), "sessions": [asdict(i) for i in items]}, ensure_ascii=False, indent=2))
        return 0
    if not items:
        print("No local sessions found.")
        return 0
    print(render_summary_table(items))
    return 0


def run_handoff_search(
    query: str,
    *,
    source: str = "all",
    limit: int = 20,
    as_json: bool = False,
    home: Path | None = None,
) -> int:
    """Handle `rotless handoff search`."""
    items = dispatch_search(source, query, limit=limit, home=home, warn=_warn)
    if as_json:
        print(json.dumps({"total": len(items), "sessions": [asdict(i) for i in items]}, ensure_ascii=False, indent=2))
        return 0 if items else 1
    if not items:
        print(f"No sessions matched '{query}'.")
        return 1
    print(render_summary_table(items))
    return 0


def run_handoff_show(
    session_id: str,
    *,
    source: str = "all",
    mode: str = "auto",
    tail: int = 8,
    turn_range: str = "",
    max_chars: int = 12000,
    include_tools: bool = False,
    raw_mode: bool = False,
    as_json: bool = False,
    home: Path | None = None,
) -> int:
    """Handle `rotless handoff show`."""
    if turn_range:
        try:
            parts = turn_range.split(":", 1)
            int(parts[0])
            int(parts[1])
        except (ValueError, IndexError):
            print(f"Invalid --range format '{turn_range}', expected START:END", file=sys.stderr)
            return 2

    candidates = dispatch_find(source, session_id, home=home, warn=_warn)
    exact = [c for c in candidates if c.session_id == session_id]
    if exact:
        chosen = exact[0]
    elif len(candidates) == 1:
        chosen = candidates[0]
    elif len(candidates) > 1:
        print(f"Multiple sessions matched '{session_id}':\n", file=sys.stderr)
        print(render_summary_table(sorted(candidates, key=lambda s: s.updated_ts, reverse=True)), file=sys.stderr)
        return 2
    else:
        print(f"Session '{session_id}' not found across local agents.", file=sys.stderr)
        return 1

    turns = dispatch_load(chosen, warn=_warn)
    if not turns:
        print(f"Session '{chosen.session_id}' ({chosen.source}) contains no readable messages.", file=sys.stderr)
        return 1

    if as_json:
        payload: dict[str, Any] = {
            "session": asdict(chosen),
            "turns": [
                {
                    "index": t.index,
                    "timestamp": t.timestamp,
                    "role": t.role,
                    "text": _maybe_redact(t.text, raw_mode),
                    "tools": [_maybe_redact(tc, raw_mode) for tc in t.tools],
                }
                for t in turns
            ],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    print(
        render_session_markdown(
            chosen,
            turns,
            mode=mode,
            tail=tail,
            turn_range=turn_range,
            max_chars=max_chars,
            include_tools=include_tools,
            raw_mode=raw_mode,
        )
    )
    return 0


__all__ = [
    "ALL_SOURCES",
    "collect_paths_and_tools",
    "render_session_markdown",
    "render_summary_table",
    "run_handoff_list",
    "run_handoff_search",
    "run_handoff_show",
]
