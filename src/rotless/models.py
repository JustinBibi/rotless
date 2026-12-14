"""Immutable data transfer objects shared across rotless layers."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class ChunkSpec:
    """Single indexed text chunk belonging to a document."""

    chunk_idx: int
    turn_start: int | None
    turn_end: int | None
    timestamp: str
    raw_text: str
    text_hash: str


@dataclass(frozen=True)
class DocSpec:
    """Normalized document specification for memory cards and session logs."""

    doc_id: str
    card_id: str
    scope: str
    origin: str
    project_root: str
    repo_key: str
    source: str
    title: str
    path: str
    tags: list[str]
    source_session: str
    source_ref: str
    mtime: float
    content_hash: str
    updated_at: str
    chunks: list[ChunkSpec]
    status: str = "stable"
    superseded_by: str = ""
    stale_after: str = ""
    verified_at: str = ""
    anchors: list[str] = field(default_factory=list)
    priority: str = "normal"
    aliases: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class SessionSummary:
    """Metadata summary for a coding agent session discovered read-only."""

    source: str
    session_id: str
    title: str
    updated_ts: float
    cwd: str = ""
    extra: str = ""
    locator: str = ""


@dataclass(frozen=True)
class Turn:
    """Single conversational turn parsed from an agent session."""

    index: int
    timestamp: str
    role: str
    text: str
    tools: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class ReviewCandidate:
    """Deterministic memory candidate surfaced by trace_audit for review."""

    candidate_hash: str
    kind: str
    title: str
    body: str
    tags: list[str]
    source_session: str
    source_ref: str
    signal_summary: str
    count: int = 1
    session_count: int = 1
    cue: str = ""
    lesson: str = ""
    evidence: str = ""
    resolution_turn: int | None = None


@dataclass(frozen=True)
class SearchHit:
    """Typed representation of a ranked search or warmup memory hit."""

    doc_id: str
    card_id: str
    scope: str
    origin: str
    project_root: str
    repo_key: str
    source: str
    title: str
    path: str
    tags: list[str]
    source_session: str
    source_ref: str
    updated_at: str
    status: str
    superseded_by: str
    stale_after: str
    verified_at: str
    is_stale: bool
    chunk_id: int | None
    chunk_idx: int
    turn_start: int | None
    turn_end: int | None
    timestamp: str
    text: str
    score: float
    match_type: str
    anchors: list[str] = field(default_factory=list)
    priority: str = "normal"
    aliases: list[str] = field(default_factory=list)
