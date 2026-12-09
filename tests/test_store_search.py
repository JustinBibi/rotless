"""Tests for SQLite ro/rw separation, FTS5 delete triggers, anti-rot demotion, and worktree dedupe."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3

import pytest

from rotless.cli import main
from rotless.config import RotlessConfig
from rotless.fs_atomic import find_git_context, sha256_text
from rotless.models import ChunkSpec, DocSpec
from rotless.store import (
    SCHEMA_VERSION,
    connect_ro,
    connect_rw,
    delete_document,
    get_document_columns,
    get_sync_meta,
    search_filtered,
    search_fts,
    upsert_document,
)
from rotless.sync import run_sync
from rotless.text_utils import parse_since_cutoff
from rotless.vault import add_card


def _make_doc(doc_id: str, card_id: str, title: str, text: str, **overrides: str) -> DocSpec:
    return DocSpec(
        doc_id=doc_id,
        card_id=card_id,
        scope="memory",
        origin=overrides.get("origin", "global"),
        project_root=overrides.get("project_root", ""),
        repo_key=overrides.get("repo_key", ""),
        source="learning",
        title=title,
        path=overrides.get("path", f"/work/vault/{card_id}.md"),
        tags=["sqlite"],
        source_session="",
        source_ref="",
        mtime=100.0,
        content_hash=sha256_text(text),
        updated_at="2026-12-06T00:00:00Z",
        chunks=[ChunkSpec(0, None, None, "2026-12-06T00:00:00Z", text, sha256_text(text))],
        status=overrides.get("status", "stable"),
        superseded_by=overrides.get("superseded_by", ""),
        stale_after=overrides.get("stale_after", ""),
    )


def test_connect_ro_returns_none_when_missing_and_blocks_writes(tmp_path: Path) -> None:
    db_path = tmp_path / "index.sqlite"
    assert connect_ro(db_path) is None

    rw = connect_rw(db_path)
    assert rw.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    rw.close()

    ro = connect_ro(db_path)
    assert ro is not None
    try:
        try:
            ro.execute("INSERT INTO sync_meta(key, value) VALUES ('k', 'v')")
            raise AssertionError("connect_ro must block writes")
        except Exception as exc:
            assert "readonly" in str(exc).lower() or "attempt to write" in str(exc).lower()
    finally:
        ro.close()


def test_fts5_trigger_leaves_zero_orphan_rows(tmp_path: Path) -> None:
    db_path = tmp_path / "index.sqlite"
    conn = connect_rw(db_path)
    doc = _make_doc("mem:global:c1", "c1", "FTS5 cleanup", "xyzzyalpha")
    upsert_document(conn, doc)
    conn.commit()
    assert conn.execute("SELECT COUNT(*) FROM chunks_fts").fetchone()[0] == 1

    # Re-upsert updates cleanly without orphan FTS rows.
    doc2 = _make_doc("mem:global:c1", "c1", "FTS5 cleanup v2", "qwertbeta")
    upsert_document(conn, doc2)
    conn.commit()
    assert conn.execute("SELECT COUNT(*) FROM chunks_fts").fetchone()[0] == 1
    assert len(search_fts(conn, "xyzzyalpha")) == 0
    assert len(search_fts(conn, "qwertbeta")) == 1

    delete_document(conn, "mem:global:c1")
    conn.commit()
    assert conn.execute("SELECT COUNT(*) FROM chunks").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM chunks_fts").fetchone()[0] == 0
    conn.close()


def test_superseded_and_stale_demotion_and_worktree_dedupe(tmp_path: Path) -> None:
    db_path = tmp_path / "index.sqlite"
    conn = connect_rw(db_path)
    old_doc = _make_doc(
        "mem:global:old1",
        "old1",
        "SQLite timeout configuration",
        "Use sqlite timeout 30s everywhere for lock handling",
        status="superseded",
        superseded_by="new1",
    )
    new_doc = _make_doc(
        "mem:global:new1",
        "new1",
        "SQLite timeout configuration",
        "Use sqlite timeout 50ms for ro and 5s for rw",
        status="stable",
    )
    wt1 = _make_doc(
        "mem:proj:aaaa1111:shared1",
        "shared1",
        "Worktree note",
        "Shared worktree pattern note",
        origin="project",
        project_root="/work/repo-main",
        repo_key="repoA",
    )
    wt2 = _make_doc(
        "mem:proj:bbbb2222:shared1",
        "shared1",
        "Worktree note",
        "Shared worktree pattern note",
        origin="project",
        project_root="/work/repo-wt",
        repo_key="repoB",
    )
    for d in (old_doc, new_doc, wt1, wt2):
        upsert_document(conn, d)
    conn.commit()

    hits = search_fts(conn, "sqlite timeout", scope="memory")
    assert hits[0]["card_id"] == "new1"
    assert hits[0]["score"] > hits[1]["score"]

    wt_hits = search_fts(conn, "worktree pattern", scope="memory", current_repo_key="repoB")
    assert len(wt_hits) == 1
    assert wt_hits[0]["repo_key"] == "repoB"
    conn.close()


def test_pure_python_git_worktree_resolution(tmp_path: Path) -> None:
    main_repo = tmp_path / "alpha-app"
    common_git = main_repo / ".git"
    wt_git_meta = common_git / "worktrees" / "feat"
    wt_git_meta.mkdir(parents=True)
    (wt_git_meta / "commondir").write_text("../..\n", encoding="utf-8")

    wt_dir = tmp_path / "alpha-app-feat"
    nested = wt_dir / "src" / "pkg"
    nested.mkdir(parents=True)
    (wt_dir / ".git").write_text(f"gitdir: {wt_git_meta}\n", encoding="utf-8")

    ctx_main = find_git_context(main_repo)
    ctx_wt = find_git_context(nested)
    assert ctx_main is not None and ctx_wt is not None
    assert ctx_main[1] == ctx_wt[1]
    assert ctx_wt[0] == wt_dir.resolve()
    assert ctx_wt[2] == "alpha-app"


def test_search_fts_collapses_docs_and_ranks_and_before_or(tmp_path: Path) -> None:
    db_path = tmp_path / "index.sqlite"
    conn = connect_rw(db_path)

    multi_chunk_doc = DocSpec(
        doc_id="mem:global:multi1",
        card_id="multi1",
        scope="memory",
        origin="global",
        project_root="",
        repo_key="",
        source="learning",
        title="SQLite Concurrency Guide",
        path="/work/vault/multi1.md",
        tags=["sqlite"],
        source_session="",
        source_ref="",
        mtime=100.0,
        content_hash=sha256_text("multi1"),
        updated_at="2026-12-06T00:00:00Z",
        chunks=[
            ChunkSpec(0, None, None, "2026-12-06T00:00:00Z", "sqlite busy timeout lock handling", sha256_text("c0")),
            ChunkSpec(1, None, None, "2026-12-06T00:00:00Z", "sqlite query_only pragma lock details", sha256_text("c1")),
        ],
    )
    partial_doc = _make_doc(
        "mem:global:part1",
        "part1",
        "SQLite Basics",
        "sqlite sqlite sqlite sqlite without the second keyword",
    )
    for d in (multi_chunk_doc, partial_doc):
        upsert_document(conn, d)
    conn.commit()

    # Default collapse_docs=True collapses multi1 to 1 hit and ranks AND match above OR-only partial hit.
    collapsed = search_fts(conn, "sqlite timeout", scope="memory", limit=5)
    assert [h["doc_id"] for h in collapsed] == ["mem:global:multi1", "mem:global:part1"]
    assert collapsed[0]["matched_chunks"] == 1

    # collapse_docs=False expands matching chunks for a single-term query.
    expanded = search_fts(conn, "sqlite", scope="memory", limit=10, collapse_docs=False)
    multi_hits = [h for h in expanded if h["doc_id"] == "mem:global:multi1"]
    assert len(multi_hits) == 2
    conn.close()


def test_schema_v2_to_v3_migration_and_connect_ro_fallback(cfg: RotlessConfig, tmp_path: Path) -> None:
    # Build a synthetic v2 SQLite DB lacking the aliases column.
    db_path = cfg.db_path
    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    raw = sqlite3.connect(str(db_path))
    raw.executescript(
        """
        CREATE TABLE documents (
            doc_id TEXT PRIMARY KEY, card_id TEXT NOT NULL DEFAULT '', scope TEXT NOT NULL,
            origin TEXT NOT NULL DEFAULT 'global', project_root TEXT NOT NULL DEFAULT '',
            repo_key TEXT NOT NULL DEFAULT '', source TEXT NOT NULL, title TEXT NOT NULL,
            path TEXT NOT NULL, tags TEXT NOT NULL, source_session TEXT NOT NULL,
            source_ref TEXT NOT NULL, mtime REAL NOT NULL, content_hash TEXT NOT NULL,
            updated_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'stable',
            superseded_by TEXT NOT NULL DEFAULT '', stale_after TEXT NOT NULL DEFAULT '',
            verified_at TEXT NOT NULL DEFAULT '', anchors TEXT NOT NULL DEFAULT '[]',
            priority TEXT NOT NULL DEFAULT 'normal'
        );
        CREATE TABLE chunks (
            chunk_id INTEGER PRIMARY KEY AUTOINCREMENT, doc_id TEXT NOT NULL, scope TEXT NOT NULL,
            chunk_idx INTEGER NOT NULL, turn_start INTEGER, turn_end INTEGER,
            timestamp TEXT NOT NULL, raw_text TEXT NOT NULL, text_hash TEXT NOT NULL
        );
        CREATE VIRTUAL TABLE chunks_fts USING fts5(fts_text, tags, title, tokenize='unicode61');
        CREATE TABLE registered_projects (
            project_root TEXT PRIMARY KEY, repo_key TEXT NOT NULL, repo_name TEXT NOT NULL,
            trusted_at TEXT, last_seen_at TEXT NOT NULL
        );
        CREATE TABLE review_state (
            candidate_hash TEXT PRIMARY KEY, kind TEXT NOT NULL, action TEXT NOT NULL,
            decided_at TEXT NOT NULL, expires_at TEXT NOT NULL DEFAULT '', target_doc_id TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE sync_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT INTO documents VALUES (
            'mem:global:legacy2', 'legacy2', 'memory', 'global', '', '', 'learning',
            'Legacy v2 card', '/tmp/legacy2.md', '["sqlite"]', '', '', 1.0, 'h1',
            '2026-12-06T00:00:00Z', 'stable', '', '', '', '[]', 'normal'
        );
        INSERT INTO chunks VALUES (1, 'mem:global:legacy2', 'memory', 0, NULL, NULL, '2026-12-06T00:00:00Z', 'v2 legacy keyword', 'th1');
        INSERT INTO chunks_fts(rowid, fts_text, tags, title) VALUES (1, 'v2 legacy keyword', 'sqlite', 'legacy v2 card');
        PRAGMA user_version = 2;
        """
    )
    raw.commit()
    raw.close()

    # connect_ro against unmigrated v2 DB must work cleanly with aliases == [].
    ro = connect_ro(db_path)
    assert ro is not None
    ro_hits = search_fts(ro, "legacy keyword", scope="memory")
    ro.close()
    assert len(ro_hits) == 1
    assert ro_hits[0]["aliases"] == []

    # connect_rw migrates v2 -> v3 without recreating chunks_fts and records indexed_schema_version = 2.
    rw = connect_rw(db_path)
    try:
        assert rw.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
        assert "aliases" in get_document_columns(rw)
        assert get_sync_meta(rw, "indexed_schema_version") == "2"
        fts_cols = [r[0] for r in rw.execute("PRAGMA table_info(chunks_fts)").fetchall()]
        assert len(fts_cols) == 3
    finally:
        rw.close()

    # Create a real card with aliases on disk and verify run_sync reindexes cleanly.
    card = add_card(cfg, "Container exit 137 debugging note.", aliases="k8s-oom,OOMKilled", tags="docker")
    summary = run_sync(cfg, scope="memory")
    assert summary["scopes"]["memory"]["updated"] >= 1
    ro2 = connect_ro(db_path)
    assert ro2 is not None
    hits = search_fts(ro2, "OOMKilled", scope="memory")
    ro2.close()
    assert any(h["doc_id"] == card["id"] for h in hits)


def test_aliases_bm25_recall_and_weight(tmp_path: Path) -> None:
    db_path = tmp_path / "index.sqlite"
    conn = connect_rw(db_path)
    alias_doc = DocSpec(
        doc_id="mem:global:al1",
        card_id="al1",
        scope="memory",
        origin="global",
        project_root="",
        repo_key="",
        source="pitfall",
        title="Container Memory Limit Note",
        path="/work/vault/al1.md",
        tags=["docker"],
        aliases=["OOMKilled", "exit137"],
        source_session="",
        source_ref="",
        mtime=100.0,
        content_hash=sha256_text("al1"),
        updated_at="2026-12-06T00:00:00Z",
        chunks=[ChunkSpec(0, None, None, "2026-12-06T00:00:00Z", "Increase pod memory request.", sha256_text("c-al1"))],
    )
    body_doc = _make_doc(
        "mem:global:body1",
        "body1",
        "Pod Restart Log",
        "Inspect exit137 events in kubelet.",
    )
    upsert_document(conn, alias_doc)
    upsert_document(conn, body_doc)
    conn.commit()

    hits = search_fts(conn, "OOMKilled", scope="memory")
    assert len(hits) == 1
    assert hits[0]["doc_id"] == "mem:global:al1"
    assert hits[0]["aliases"] == ["OOMKilled", "exit137"]

    # Alias hit (1.5x tags weight) ranks ahead of body-only hit (1.0x weight).
    weight_hits = search_fts(conn, "exit137", scope="memory")
    assert [h["doc_id"] for h in weight_hits] == ["mem:global:al1", "mem:global:body1"]
    conn.close()


def test_multi_dimensional_search_filters_and_cli(
    cfg: RotlessConfig,
    fake_git_repo: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_path = cfg.db_path
    conn = connect_rw(db_path)
    now = datetime.now(timezone.utc)
    recent_ts = (now - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    old_ts = (now - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Seed 60 non-matching global learning cards to verify SQL-level filtering avoids post-limit starvation.
    for idx in range(60):
        upsert_document(
            conn,
            DocSpec(
                doc_id=f"mem:global:noise{idx}",
                card_id=f"noise{idx}",
                scope="memory",
                origin="global",
                project_root="",
                repo_key="",
                source="learning",
                title=f"Noise sqlite lock note {idx}",
                path=f"/work/vault/noise{idx}.md",
                tags=["sqlite"],
                source_session="",
                source_ref="",
                mtime=100.0 + idx,
                content_hash=sha256_text(f"noise{idx}"),
                updated_at=recent_ts,
                chunks=[ChunkSpec(0, None, None, recent_ts, f"sqlite lock noise entry {idx}", sha256_text(f"nc{idx}"))],
                status="stable",
            ),
        )

    target_proj = DocSpec(
        doc_id="mem:proj:r1:p1",
        card_id="p1",
        scope="memory",
        origin="project",
        project_root=str(fake_git_repo),
        repo_key="r1",
        source="pitfall",
        title="Target SQLite Pitfall",
        path=str(fake_git_repo / ".rotless" / "memories" / "p1.md"),
        tags=["sqlite", "ci"],
        aliases=["db-lock"],
        source_session="",
        source_ref="",
        mtime=200.0,
        content_hash=sha256_text("p1"),
        updated_at=recent_ts,
        chunks=[ChunkSpec(0, None, None, recent_ts, "sqlite lock pitfall in ci", sha256_text("pc1"))],
        status="stable",
    )
    old_sup = DocSpec(
        doc_id="mem:proj:r1:p2",
        card_id="p2",
        scope="memory",
        origin="project",
        project_root=str(fake_git_repo),
        repo_key="r1",
        source="pitfall",
        title="Old Superseded Pitfall",
        path=str(fake_git_repo / ".rotless" / "memories" / "p2.md"),
        tags=["sqlite"],
        source_session="",
        source_ref="",
        mtime=50.0,
        content_hash=sha256_text("p2"),
        updated_at=old_ts,
        chunks=[ChunkSpec(0, None, None, old_ts, "sqlite lock superseded pitfall", sha256_text("pc2"))],
        status="superseded",
        superseded_by="p1",
    )
    upsert_document(conn, target_proj)
    upsert_document(conn, old_sup)
    conn.commit()

    # FTS + combined filters must find p1 even with 60 higher/matching noise docs in DB.
    fts_hits = search_fts(
        conn,
        "sqlite lock",
        scope="memory",
        card_type="pitfall",
        status="stable",
        origin="local",
        since="7d",
        limit=5,
    )
    assert [h["card_id"] for h in fts_hits] == ["p1"]

    # Filter-only search without query text.
    filt_hits = search_filtered(
        conn,
        scope="memory",
        card_type="pitfall",
        status="superseded",
        origin="project",
        limit=5,
    )
    assert [h["card_id"] for h in filt_hits] == ["p2"]
    conn.close()

    # CLI filter-only invocation (--no-sync so synthetic DB rows stay intact).
    rc = main(
        [
            "--home",
            str(cfg.data_dir),
            "search",
            "--no-sync",
            "--type",
            "pitfall",
            "--status",
            "stable",
            "--origin",
            "local",
            "--since",
            "24h",
            "--json",
        ]
    )
    assert rc == 0
    payload = capsys.readouterr().out
    assert '"p1"' in payload
    assert '"p2"' not in payload

    # Invalid --since must exit with code 2.
    rc_bad = main(["--home", str(cfg.data_dir), "search", "--no-sync", "--since", "not-a-date"])
    assert rc_bad == 2
    rc_huge = main(["--home", str(cfg.data_dir), "search", "--no-sync", "--since", "99999999999d"])
    assert rc_huge == 2


def test_worktree_dedupe_preserves_rank_in_place(tmp_path: Path) -> None:
    db_path = tmp_path / "index.sqlite"
    conn = connect_rw(db_path)

    # cardA in repoA ranks #1; cardB ranks #2; cardC ranks #3; cardA in repoB ranks lower due to long filler.
    filler = " ".join(["unrelated"] * 40)
    docs = [
        _make_doc(
            "mem:proj:aaaa1111:cardA",
            "cardA",
            "wal lock retry",
            "wal lock retry wal lock retry",
            origin="project",
            project_root="/work/repo-main",
            repo_key="repoA",
        ),
        _make_doc(
            "mem:global:cardB",
            "cardB",
            "wal lock guide",
            "wal lock guide notes",
        ),
        _make_doc(
            "mem:global:cardC",
            "cardC",
            "wal note",
            "wal lock overview details",
        ),
        _make_doc(
            "mem:proj:bbbb2222:cardA",
            "cardA",
            "misc note",
            f"wal lock {filler}",
            origin="project",
            project_root="/work/repo-wt",
            repo_key="repoB",
        ),
    ]
    for d in docs:
        upsert_document(conn, d)
    conn.commit()

    hits = search_fts(conn, "wal lock", scope="memory", limit=2, current_repo_key="repoB")
    conn.close()
    assert [h["card_id"] for h in hits] == ["cardA", "cardB"]
    assert hits[0]["repo_key"] == "repoB"


def test_search_filtered_multi_worktree_dedupe_and_tag_starvation(tmp_path: Path) -> None:
    db_path = tmp_path / "index.sqlite"
    conn = connect_rw(db_path)

    # Four worktrees of card1 (with preferred repoB having the oldest updated_at) plus card2.
    wt_specs = [
        ("mem:proj:a1:c1", "c1", "repoA", "2026-12-06T05:00:00Z"),
        ("mem:proj:c1:c1", "c1", "repoC", "2026-12-06T04:00:00Z"),
        ("mem:proj:d1:c1", "c1", "repoD", "2026-12-06T03:00:00Z"),
        ("mem:proj:a1:c2", "c2", "repoA", "2026-12-06T02:00:00Z"),
        ("mem:proj:b1:c1", "c1", "repoB", "2026-12-06T01:00:00Z"),
    ]
    for doc_id, card_id, rkey, ts in wt_specs:
        upsert_document(
            conn,
            DocSpec(
                doc_id=doc_id,
                card_id=card_id,
                scope="memory",
                origin="project",
                project_root=f"/work/{rkey}",
                repo_key=rkey,
                source="rule",
                title=f"Rule {card_id}",
                path=f"/work/{rkey}/.rotless/memories/{card_id}.md",
                tags=["ci"],
                source_session="",
                source_ref="",
                mtime=100.0,
                content_hash=sha256_text(doc_id),
                updated_at=ts,
                chunks=[ChunkSpec(0, None, None, ts, f"Rule body {card_id}", sha256_text(f"ch-{doc_id}"))],
            ),
        )

    # Seed 65 noise docs with tag 'other' and 1 lower-ranked doc with 'rare-tag' to verify tag starvation retry.
    for idx in range(65):
        upsert_document(
            conn,
            DocSpec(
                doc_id=f"mem:global:tagnoise{idx}",
                card_id=f"tagnoise{idx}",
                scope="memory",
                origin="global",
                project_root="",
                repo_key="",
                source="learning",
                title="quorum consensus",
                path=f"/work/vault/tagnoise{idx}.md",
                tags=["other"],
                source_session="",
                source_ref="",
                mtime=100.0,
                content_hash=sha256_text(f"tn{idx}"),
                updated_at="2026-12-05T00:00:00Z",
                chunks=[ChunkSpec(0, None, None, "2026-12-05T00:00:00Z", "quorum consensus", sha256_text(f"tnc{idx}"))],
            ),
        )
    long_filler = " ".join(["padding"] * 60)
    upsert_document(
        conn,
        DocSpec(
            doc_id="mem:global:rare1",
            card_id="rare1",
            scope="memory",
            origin="global",
            project_root="",
            repo_key="",
            source="learning",
            title="notes",
            path="/work/vault/rare1.md",
            tags=["rare-tag"],
            source_session="",
            source_ref="",
            mtime=100.0,
            content_hash=sha256_text("rare1"),
            updated_at="2026-12-05T00:00:00Z",
            chunks=[ChunkSpec(0, None, None, "2026-12-05T00:00:00Z", f"quorum {long_filler}", sha256_text("rc1"))],
        ),
    )
    conn.commit()

    filt = search_filtered(conn, scope="memory", tags=["ci"], limit=2, current_repo_key="repoB")
    assert [h["card_id"] for h in filt] == ["c1", "c2"]
    assert filt[0]["repo_key"] == "repoB"

    tag_hits = search_fts(conn, "quorum", scope="memory", tags=["rare-tag"], limit=5)
    assert [h["card_id"] for h in tag_hits] == ["rare1"]
    conn.close()


def test_parse_since_cutoff_overflow_raises_value_error() -> None:
    with pytest.raises(ValueError, match="out of supported date range"):
        parse_since_cutoff("99999999999d")
    with pytest.raises(ValueError, match="out of supported date range"):
        parse_since_cutoff("4000000d")
