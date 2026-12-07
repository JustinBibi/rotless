"""Tests for code-anchor parsing, AST/regex symbol checks, subpath matching, and SQLite v1->v2 migration."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from rotless.anchors import (
    anchor_matches_subpath,
    check_anchor_full,
    check_anchor_path_exists,
    normalize_anchors,
    normalize_priority,
    parse_anchor,
    validate_anchors,
    validate_priority,
)
from rotless.config import RotlessConfig
from rotless.lint import run_lint
from rotless.store import SCHEMA_VERSION, connect_ro, connect_rw, get_document_columns, search_fts
from rotless.sync import maybe_auto_sync
from rotless.vault import add_card
from rotless.warmup import run_warmup


def test_priority_and_anchor_normalization_and_validation() -> None:
    assert normalize_priority("PINNED") == "pinned"
    assert normalize_priority("invalid") == "normal"
    assert validate_priority("high") == "high"
    with pytest.raises(ValueError, match="Invalid priority"):
        validate_priority("urgent")

    assert normalize_anchors("src\\foo.py, src/foo.py, src/bar.py::baz ") == [
        "src/foo.py",
        "src/bar.py::baz",
    ]
    assert validate_anchors("src\\foo.py, ./src/foo.py, src/bar.py::baz ") == [
        "src/foo.py",
        "src/bar.py::baz",
    ]
    assert parse_anchor("src/store/::connect_ro") == ("src/store/", "connect_ro")
    assert parse_anchor("src/rotless/warmup.py") == ("src/rotless/warmup.py", "")

    for bad in (
        "/etc/passwd",
        "../secret.py",
        "src/../etc/passwd",
        "C:\\work\\a.py",
        "src/a.py::",
        "::sym",
        "src/a.py\n::sym",
        "src/a\t.py",
        "src/a.py::" + "a." * 9 + "b",
        "a/" * 300 + "b.py",
    ):
        with pytest.raises(ValueError):
            parse_anchor(bad)
        with pytest.raises(ValueError):
            validate_anchors(bad)


def test_anchor_existence_symlink_and_symbol_checks(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    py_file = repo / "src" / "app.py"
    py_file.write_text(
        "SCHEMA_VERSION: int = 2\n"
        "DEFAULT_LIMIT = 10\n\n"
        "class Engine:\n"
        "    async def run_async(self):\n"
        "        local_tmp = 1\n"
        "        return local_tmp\n\n"
        "def helper():\n"
        "    return 2\n",
        encoding="utf-8",
    )
    ts_file = repo / "src" / "util.ts"
    ts_file.write_text("export function parseToken(x: string) { return x; }\n", encoding="utf-8")
    broken_py = repo / "src" / "broken.py"
    broken_py.write_text("def fallback_symbol(:\n", encoding="utf-8")
    deep_py = repo / "src" / "deep.py"
    deep_py.write_text("VAL = " + " + ".join(["1"] * 1500) + "\n", encoding="utf-8")
    nul_py = repo / "src" / "nul.py"
    nul_py.write_bytes(b"def ok(): pass\n\x00")

    outside = tmp_path / "outside.py"
    outside.write_text("def secret(): pass\n", encoding="utf-8")
    link = repo / "src" / "escape.py"
    link.symlink_to(outside)

    assert check_anchor_path_exists("src/", repo)[0]
    assert not check_anchor_path_exists("src/app.py/", repo)[0]
    assert check_anchor_path_exists("src/app.py::Engine.run_async", repo)[0]
    assert not check_anchor_path_exists("src/escape.py", repo)[0]
    assert not check_anchor_path_exists("src/missing.py", repo)[0]

    assert check_anchor_full("src/app.py::helper", repo)[0]
    assert check_anchor_full("src/app.py::Engine", repo)[0]
    assert check_anchor_full("src/app.py::Engine.run_async", repo)[0]
    assert check_anchor_full("src/app.py::SCHEMA_VERSION", repo)[0]
    assert check_anchor_full("src/app.py::DEFAULT_LIMIT", repo)[0]
    assert not check_anchor_full("src/app.py::local_tmp", repo)[0]
    assert not check_anchor_full("src/app.py::nonexistent", repo)[0]
    assert not check_anchor_full("src/::helper", repo)[0]
    assert check_anchor_full("src/broken.py::fallback_symbol", repo)[0]
    assert check_anchor_full("src/deep.py::VAL", repo)[0]
    assert check_anchor_full("src/nul.py::ok", repo)[0]

    assert check_anchor_full("src/util.ts::parseToken", repo)[0]
    assert not check_anchor_full("src/util.ts::missingFn", repo)[0]


def test_add_card_rejects_trailing_colon_anchor(cfg: RotlessConfig) -> None:
    with pytest.raises(ValueError, match="empty symbol"):
        add_card(cfg, "Bad anchor syntax.", tags="global", anchors="src/a.py::")


def test_anchor_matches_subpath() -> None:
    assert anchor_matches_subpath("src/store/conn.py::connect_ro", "src/store/conn.py")
    assert anchor_matches_subpath("src/store/", "src/store/conn.py")
    assert anchor_matches_subpath("src/store/conn.py", "src/store")
    assert not anchor_matches_subpath("src/store/conn.py", "src/review.py")
    assert not anchor_matches_subpath("src/store/conn.py", ".")


def test_sqlite_v1_to_v2_migration_and_ro_compat(cfg: RotlessConfig) -> None:
    # Build a legacy v1 SQLite database lacking anchors and priority columns.
    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    raw_conn = sqlite3.connect(str(cfg.db_path))
    raw_conn.executescript(
        """
        CREATE TABLE documents (
            doc_id TEXT PRIMARY KEY,
            card_id TEXT NOT NULL DEFAULT '',
            scope TEXT NOT NULL,
            origin TEXT NOT NULL DEFAULT 'global',
            project_root TEXT NOT NULL DEFAULT '',
            repo_key TEXT NOT NULL DEFAULT '',
            source TEXT NOT NULL,
            title TEXT NOT NULL,
            path TEXT NOT NULL,
            tags TEXT NOT NULL,
            source_session TEXT NOT NULL,
            source_ref TEXT NOT NULL,
            mtime REAL NOT NULL,
            content_hash TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'stable',
            superseded_by TEXT NOT NULL DEFAULT '',
            stale_after TEXT NOT NULL DEFAULT '',
            verified_at TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE chunks (
            chunk_id INTEGER PRIMARY KEY AUTOINCREMENT,
            doc_id TEXT NOT NULL,
            scope TEXT NOT NULL,
            chunk_idx INTEGER NOT NULL,
            turn_start INTEGER,
            turn_end INTEGER,
            timestamp TEXT NOT NULL,
            raw_text TEXT NOT NULL,
            text_hash TEXT NOT NULL
        );
        CREATE VIRTUAL TABLE chunks_fts USING fts5(fts_text, tags, title, tokenize='unicode61');
        CREATE TABLE registered_projects (
            project_root TEXT PRIMARY KEY,
            repo_key TEXT NOT NULL,
            repo_name TEXT NOT NULL,
            trusted_at TEXT,
            last_seen_at TEXT NOT NULL
        );
        CREATE TABLE review_state (
            candidate_hash TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            action TEXT NOT NULL,
            decided_at TEXT NOT NULL,
            expires_at TEXT NOT NULL DEFAULT '',
            target_doc_id TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE sync_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT INTO chunks(chunk_id, doc_id, scope, chunk_idx, turn_start, turn_end, timestamp, raw_text, text_hash)
        VALUES (1, 'mem:global:old-1', 'memory', 0, NULL, NULL, '2026-12-01T00:00:00Z', 'legacy sqlite rule', 'ch1');
        INSERT INTO chunks_fts(rowid, fts_text, tags, title) VALUES (1, 'legacy sqlite rule', 'global', 'legacy card');
        PRAGMA user_version = 1;
        """
    )
    cfg.memories_dir.mkdir(parents=True, exist_ok=True)
    legacy_md = cfg.memories_dir / "legacy-1.md"
    legacy_md.write_text(
        '---\nid: "old-1"\ntitle: "Legacy Card"\ntags: ["global"]\n'
        'priority: "high"\nanchors: ["src/legacy.py"]\nstatus: "stable"\n'
        'updated_at: "2026-12-01T00:00:00Z"\n---\n\nlegacy sqlite rule\n',
        encoding="utf-8",
    )
    raw_conn.execute(
        "INSERT INTO documents VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "mem:global:old-1",
            "old-1",
            "memory",
            "global",
            "",
            "",
            "learning",
            "Legacy Card",
            str(legacy_md),
            '["global"]',
            "",
            "",
            legacy_md.stat().st_mtime,
            "unchanged-hash",
            "2026-12-01T00:00:00Z",
            "stable",
            "",
            "",
            "",
        ),
    )
    raw_conn.commit()
    raw_conn.close()

    # connect_ro on unmigrated v1 DB must degrade gracefully across search, warmup, and lint.
    ro = connect_ro(cfg.db_path)
    assert ro is not None
    assert "anchors" not in get_document_columns(ro)
    hits = search_fts(ro, "legacy", scope="memory")
    ro.close()
    assert len(hits) == 1
    assert hits[0]["anchors"] == []
    assert hits[0]["priority"] == "normal"

    warm_v1 = run_warmup(cfg)
    assert "Legacy Card" in warm_v1["context_text"]
    lint_v1 = run_lint(cfg)
    assert lint_v1["total_memories"] == 1

    # connect_rw upgrades v1 -> v2 atomically and marks indexed_schema_version = 1.
    rw = connect_rw(cfg.db_path)
    ver = int(rw.execute("PRAGMA user_version").fetchone()[0])
    cols = get_document_columns(rw)
    rw.close()
    assert ver == SCHEMA_VERSION
    assert {"anchors", "priority"}.issubset(cols)

    # maybe_auto_sync detects v1->v2 upgrade and automatically reindexes anchors & priority without --force.
    assert maybe_auto_sync(cfg, scope="memory") is True
    ro2 = connect_ro(cfg.db_path)
    assert ro2 is not None
    hits2 = search_fts(ro2, "legacy", scope="memory")
    ro2.close()
    assert hits2[0]["priority"] == "high"
    assert hits2[0]["anchors"] == ["src/legacy.py"]
