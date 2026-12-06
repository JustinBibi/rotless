"""Fault-isolated dispatcher across 7 local coding agent session stores."""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from ..models import SessionSummary, Turn
from . import antigravity, claude_code, codex, community

TIER1_SOURCES = ("claude-code", "codex", "antigravity", "antigravity-cli")
TIER2_SOURCES = ("opencode", "openclaw", "hermes")
ALL_SOURCES = (*TIER1_SOURCES, *TIER2_SOURCES)

_LIST_HANDLERS = {
    "antigravity": lambda limit, home: antigravity.list_sessions("antigravity", limit, home=home),
    "antigravity-cli": lambda limit, home: antigravity.list_sessions("antigravity-cli", limit, home=home),
    "claude-code": claude_code.list_sessions,
    "codex": codex.list_sessions,
    "opencode": community.opencode_list,
    "openclaw": community.openclaw_list,
    "hermes": community.hermes_list,
}

_SEARCH_HANDLERS = {
    "antigravity": lambda q, limit, home: antigravity.search_sessions("antigravity", q, limit, home=home),
    "antigravity-cli": lambda q, limit, home: antigravity.search_sessions("antigravity-cli", q, limit, home=home),
    "claude-code": claude_code.search_sessions,
    "codex": codex.search_sessions,
    "opencode": community.opencode_search,
    "openclaw": community.openclaw_search,
    "hermes": community.hermes_search,
}

_FIND_HANDLERS = {
    "antigravity": lambda t, home: antigravity.find_sessions("antigravity", t, home=home),
    "antigravity-cli": lambda t, home: antigravity.find_sessions("antigravity-cli", t, home=home),
    "claude-code": claude_code.find_sessions,
    "codex": codex.find_sessions,
    "opencode": community.opencode_find,
    "openclaw": community.openclaw_find,
    "hermes": community.hermes_find,
}

_LOAD_HANDLERS = {
    "antigravity": antigravity.load_turns,
    "antigravity-cli": antigravity.load_turns,
    "claude-code": claude_code.load_turns,
    "codex": codex.load_turns,
    "opencode": community.opencode_load,
    "openclaw": community.openclaw_load,
    "hermes": community.hermes_load,
}


def dispatch_list(
    source: str,
    limit: int = 20,
    *,
    home: Path | None = None,
    warn: Callable[[str], None] | None = None,
) -> list[SessionSummary]:
    """List sessions for one or all sources with per-adapter fault isolation."""
    targets = ALL_SOURCES if source == "all" else (source,)
    items: list[SessionSummary] = []
    for src in targets:
        fn = _LIST_HANDLERS.get(src)
        if fn is None:
            continue
        try:
            items.extend(fn(limit, home))
        except Exception as exc:
            if warn:
                warn(f"Session adapter '{src}' list failed: {exc}")
    items.sort(key=lambda s: s.updated_ts, reverse=True)
    return items[:limit]


def dispatch_search(
    source: str,
    query: str,
    limit: int = 20,
    *,
    home: Path | None = None,
    warn: Callable[[str], None] | None = None,
) -> list[SessionSummary]:
    """Search sessions for one or all sources with per-adapter fault isolation."""
    targets = ALL_SOURCES if source == "all" else (source,)
    dedup: dict[tuple[str, str], SessionSummary] = {}
    for src in targets:
        fn = _SEARCH_HANDLERS.get(src)
        if fn is None:
            continue
        try:
            for item in fn(query, limit, home):
                dedup[(item.source, item.session_id)] = item
        except Exception as exc:
            if warn:
                warn(f"Session adapter '{src}' search failed: {exc}")
    items = sorted(dedup.values(), key=lambda s: s.updated_ts, reverse=True)
    return items[:limit]


def dispatch_find(
    source: str,
    target: str,
    *,
    home: Path | None = None,
    warn: Callable[[str], None] | None = None,
) -> list[SessionSummary]:
    """Find candidate sessions matching an ID or prefix across one or all sources."""
    targets = ALL_SOURCES if source == "all" else (source,)
    out: list[SessionSummary] = []
    for src in targets:
        fn = _FIND_HANDLERS.get(src)
        if fn is None:
            continue
        try:
            out.extend(fn(target, home))
        except Exception as exc:
            if warn:
                warn(f"Session adapter '{src}' find failed: {exc}")
    return out


def dispatch_load(
    summary: SessionSummary,
    *,
    warn: Callable[[str], None] | None = None,
) -> list[Turn]:
    """Load turns for a single SessionSummary with fault isolation."""
    fn = _LOAD_HANDLERS.get(summary.source)
    if fn is None:
        return []
    try:
        return fn(summary)
    except Exception as exc:
        if warn:
            warn(f"Session adapter '{summary.source}' load failed: {exc}")
        return []
