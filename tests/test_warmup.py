"""Tests for warmup latency, direct disk freshness, global tag scoping, and fencing budget."""

from __future__ import annotations

import json
import time
from pathlib import Path

from rotless.config import RotlessConfig
from rotless.fs_atomic import sha256_text
from rotless.models import ChunkSpec, DocSpec
from rotless.store import connect_rw, trust_project, upsert_document
from rotless.vault import add_card
from rotless.warmup import emit_warmup_output, run_warmup


def test_warmup_direct_disk_freshness_and_global_scope(cfg: RotlessConfig, fake_git_repo: Path) -> None:
    # Card from unrelated project must NOT leak into fake_git_repo warmup.
    add_card(cfg, "Secret unrelated project detail.", tags="project:other-repo")
    # Explicit global card SHOULD appear as fallback.
    add_card(cfg, "Global Python style rule: use pathlib.", tags="global,python", title="Global pathlib rule")
    # Local card created via --local.
    add_card(cfg, "Repo rule: run pytest -q.", tags="ci", local=True, cwd=fake_git_repo, title="Repo pytest rule")

    # Simulate git pull dropping a brand-new file directly into .rotless/memories without running sync.
    pulled = fake_git_repo / ".rotless" / "memories" / "pulled-card.md"
    pulled.write_text(
        '---\nid: "pulled-01"\ntitle: "Pulled team tip"\ntags: ["team"]\nstatus: "stable"\n---\n\nAlways migrate DB cleanly.\n',
        encoding="utf-8",
    )

    res = run_warmup(cfg, cwd=fake_git_repo, explain=True)
    ctx = res["context_text"]
    assert "Pulled team tip" in ctx
    assert "Repo pytest rule" in ctx
    assert "Global pathlib rule" in ctx
    assert "Secret unrelated project detail" not in ctx
    assert res["elapsed_ms"] < 50.0


def test_warmup_budget_preserves_closing_fence_tags(cfg: RotlessConfig, fake_git_repo: Path) -> None:
    conn = connect_rw(cfg.db_path)
    trust_project(conn, fake_git_repo, "rk1", "sample-repo")
    conn.commit()
    conn.close()

    add_card(cfg, "Important tip " * 150, tags="global", title="Long card")
    res = run_warmup(cfg, cwd=fake_git_repo, budget=450)
    ctx = res["context_text"]
    assert len(ctx) <= 450
    # Extract nonce tag and verify closing tag exists intact.
    start = ctx.index("<untrusted-memory-")
    tag_name = ctx[start + 1 : ctx.index(" ", start)]
    assert f"</{tag_name}>" in ctx


def test_warmup_hook_formats_and_tty_empty_message(
    cfg: RotlessConfig,
    tmp_path: Path,
    capsys,
) -> None:
    empty_res = run_warmup(cfg, cwd=tmp_path)
    emit_warmup_output(empty_res, fmt="claude-hook")
    assert capsys.readouterr().out == ""

    emit_warmup_output(empty_res, fmt="text", is_tty=True)
    assert "0 active cards matched" in capsys.readouterr().out

    add_card(cfg, "Global tip", tags="global")
    hit_res = run_warmup(cfg, cwd=tmp_path)
    emit_warmup_output(hit_res, fmt="claude-hook")
    payload = json.loads(capsys.readouterr().out)
    assert payload["hookSpecificOutput"]["hookEventName"] == "SessionStart"

    # Measure in-process query speed baseline.
    t0 = time.monotonic()
    run_warmup(cfg, cwd=tmp_path)
    assert (time.monotonic() - t0) * 1000 < 50.0


def test_warmup_multi_chunk_global_card_has_no_overlap_duplication(
    cfg: RotlessConfig,
    tmp_path: Path,
) -> None:
    body = "Intro paragraph.\n\n" + " ".join(f"token{i}" for i in range(260)) + "\n\nFinal line."
    add_card(cfg, body, tags="global", title="Long Global Rule")

    # DB-only fallback row with multi-chunk overlap should stitch cleanly in chunk_idx order.
    conn = connect_rw(cfg.db_path)
    upsert_document(
        conn,
        DocSpec(
            doc_id="mem:global:dbonly",
            card_id="dbonly",
            scope="memory",
            origin="global",
            project_root="",
            repo_key="",
            source="learning",
            title="DB Fallback Card",
            path="",
            tags=["global"],
            source_session="",
            source_ref="",
            mtime=1.0,
            content_hash=sha256_text("dbonly"),
            updated_at="2025-01-01T00:00:00Z",
            chunks=[
                ChunkSpec(0, None, None, "2025-01-01T00:00:00Z", "Alpha block OVERLAP_SEGMENT_TOKEN_1234", sha256_text("a")),
                ChunkSpec(1, None, None, "2025-01-01T00:00:00Z", "OVERLAP_SEGMENT_TOKEN_1234 Beta block", sha256_text("b")),
            ],
        ),
    )
    conn.commit()
    conn.close()

    res = run_warmup(cfg, cwd=tmp_path, budget=8000)
    ctx = res["context_text"]
    assert ctx.count("token130 ") == 1
    assert "Final line." in ctx
    assert ctx.count("OVERLAP_SEGMENT_TOKEN_1234") == 1
    assert "Alpha block OVERLAP_SEGMENT_TOKEN_1234 Beta block" in ctx
