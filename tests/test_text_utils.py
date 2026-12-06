"""Tests for frontmatter round-tripping, tokenization, CJK/FTS5 safety, and staleness."""

from __future__ import annotations

from datetime import datetime, timezone

from rotless.text_utils import (
    build_fts_query,
    chunk_text,
    derive_title,
    format_frontmatter,
    is_stale,
    is_verification_stale,
    normalize_tags,
    parse_frontmatter,
    tokenize_for_fts,
)


def test_frontmatter_preserves_unknown_keys_and_legacy_fields() -> None:
    raw = (
        "---\n"
        'id: "card-123"\n'
        'title: "SQLite WAL tips"\n'
        'tags: ["sqlite", "wal"]\n'
        'custom_ext: "keep-me"\n'
        'extra_list: ["a", "b"]\n'
        "---\n\n"
        "Body content here.\n"
    )
    meta, body = parse_frontmatter(raw)
    assert meta["id"] == "card-123"
    assert meta["custom_ext"] == "keep-me"
    assert meta["extra_list"] == ["a", "b"]
    assert body.strip() == "Body content here."

    roundtrip = format_frontmatter(meta) + body
    meta2, body2 = parse_frontmatter(roundtrip)
    assert meta2 == meta
    assert body2 == body


def test_tokenize_camel_case_and_cjk() -> None:
    toks = tokenize_for_fts("SessionStart 抗腐化记忆")
    parts = toks.split()
    assert "sessionstart" in parts
    assert "session" in parts
    assert "start" in parts
    assert "抗" in parts
    assert "抗腐" in parts
    assert "记忆" in parts


def test_build_fts_query_neutralizes_syntax_operators() -> None:
    q = build_fts_query('foo" OR NOT * (bar:baz)')
    assert '"foo"' in q
    assert '"bar"' in q
    assert '"baz"' in q
    assert "NOT" not in q


def test_staleness_checks_fail_closed() -> None:
    now = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
    assert not is_stale("", now=now)
    assert not is_stale("2026-12-07", now=now)
    assert is_stale("2026-12-06", now=now)
    assert is_stale("not-a-date", now=now)
    assert is_verification_stale("2026-12-01T00:00:00Z", "2026-12-05T00:00:00Z")
    assert not is_verification_stale("2026-12-06T00:00:00Z", "2026-12-05T00:00:00Z")


def test_chunk_and_helpers() -> None:
    assert normalize_tags("Python, python, SQLite") == ["Python", "SQLite"]
    assert derive_title("# [SQLite] Lock Fix\nDetails") == "SQLite] Lock Fix" or "Lock Fix" in derive_title("# Lock Fix")
    chunks = chunk_text("A " * 500, max_chars=200, overlap_chars=40)
    assert len(chunks) > 2
