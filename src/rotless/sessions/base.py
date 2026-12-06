"""Shared read-only SQLite, JSONL, timestamp, and extraction helpers for session adapters."""

from __future__ import annotations

import json
import os
import re
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import quote

USER_REQ_RE = re.compile(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", re.S)
PATH_RE = re.compile(r"(?:~/|/(?:Users|home)/[^/\s\"'`]+/)[^\s\"'`,;)>\]\}]+")
TOOL_ARG_KEYS = ("Path", "path", "file_path", "CommandLine", "command", "query", "Query", "url", "Url")


def user_home(home: Path | None = None) -> Path:
    """Resolve current user home dynamically so tests can isolate HOME."""
    if home is not None:
        return home
    return Path.home()


def open_ro_db(path: str | Path) -> sqlite3.Connection | None:
    """Open an external SQLite database strictly in read-only URI mode."""
    p = Path(path)
    if p.is_symlink() or not p.is_file():
        return None
    uri = f"file:{quote(str(p), safe='/:')}?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=1.0)
        conn.execute("PRAGMA query_only = ON")
        return conn
    except sqlite3.Error:
        return None


def parse_ts(val: Any) -> float:
    """Normalize seconds, milliseconds, or ISO-8601 strings to epoch seconds."""
    if val is None or val == "":
        return 0.0
    if isinstance(val, (int, float)):
        num = float(val)
        return num / 1000.0 if num > 1e12 else num
    text = str(val).strip()
    if text.startswith("0001-01-01"):
        return 0.0
    try:
        num = float(text)
        return num / 1000.0 if num > 1e12 else num
    except ValueError:
        pass
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def fmt_ts(ts: float) -> str:
    """Format epoch seconds as local YYYY-MM-DD HH:MM:SS."""
    if ts <= 0:
        return "-"
    try:
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
    except (OSError, OverflowError, ValueError):
        return "-"


def clean_preview(text: str, limit: int = 120) -> str:
    """Collapse whitespace and truncate text for single-line display."""
    flat = " ".join((text or "").split())
    return flat if len(flat) <= limit else flat[: limit - 1] + "…"


def fts_quote(query: str) -> str:
    """Wrap query in double quotes to prevent SQLite FTS5 syntax errors."""
    return '"' + query.replace('"', '""') + '"'


def summarize_tool_args(args: Any) -> str:
    """Extract the most informative argument value from a tool payload."""
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            return clean_preview(args, 80)
    if isinstance(args, dict):
        for key in TOOL_ARG_KEYS:
            if key in args and args[key]:
                return clean_preview(str(args[key]), 80)
        for val in args.values():
            if val:
                return clean_preview(str(val), 80)
    return ""


def extract_block_parts(content: Any) -> tuple[str, list[str], list[str]]:
    """Parse string or structured message blocks into text, tool summaries, and tool outputs."""
    if isinstance(content, str):
        return content.strip(), [], []
    if not isinstance(content, list):
        return str(content or "").strip(), [], []
    texts: list[str] = []
    tools: list[str] = []
    outputs: list[str] = []
    for item in content:
        if not isinstance(item, dict):
            texts.append(str(item))
            continue
        btype = item.get("type", "")
        if btype == "text" and item.get("text"):
            texts.append(str(item["text"]))
        elif btype in ("tool_use", "toolCall"):
            name = item.get("name") or item.get("toolName") or "tool"
            arg = summarize_tool_args(item.get("input") or item.get("arguments"))
            tools.append(f"tool:{name}({arg})" if arg else f"tool:{name}")
        elif btype == "tool_result":
            out = item.get("content", "")
            if isinstance(out, list):
                out = " ".join(str(x.get("text", x)) if isinstance(x, dict) else str(x) for x in out)
            outputs.append(str(out))
    return "\n".join(texts).strip(), tools, outputs


def iter_jsonl(path: str | Path) -> Iterator[dict[str, Any]]:
    """Yield parsed JSON dicts from a JSONL file, skipping malformed lines."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        yield obj
                except ValueError:
                    continue
    except OSError:
        return


def strip_openclaw_meta(text: str) -> str:
    """Remove untrusted metadata wrapper from user prompt previews."""
    if "Conversation info (untrusted metadata):" not in text:
        return text
    parts = text.split("```")
    return parts[-1].strip() if len(parts) >= 3 else text


def safe_mtime(path: str | Path) -> float:
    """Return file mtime or 0.0 on OS errors."""
    try:
        return os.path.getmtime(path)
    except OSError:
        return 0.0
