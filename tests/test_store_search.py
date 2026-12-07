"""Tests for SQLite ro/rw separation, FTS5 delete triggers, anti-rot demotion, and worktree dedupe."""

from __future__ import annotations

from pathlib import Path

from rotless.fs_atomic import find_git_context, sha256_text
from rotless.models import ChunkSpec, DocSpec
from rotless.store import SCHEMA_VERSION, connect_ro, connect_rw, delete_document, search_fts, upsert_document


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
