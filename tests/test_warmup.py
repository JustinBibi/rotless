"""Tests for warmup latency, direct disk freshness, global tag scoping, and fencing budget."""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

from rotless.cli import main
from rotless.config import RotlessConfig
from rotless.fs_atomic import sha256_text
from rotless.models import ChunkSpec, DocSpec
from rotless.store import connect_rw, trust_project, upsert_document
from rotless.vault import add_card, edit_card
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


def test_warmup_priority_type_cwd_anchor_drift_and_budget(
    cfg: RotlessConfig,
    fake_git_repo: Path,
) -> None:
    (fake_git_repo / "src" / "store").mkdir(parents=True)
    (fake_git_repo / "src" / "store" / "conn.py").write_text("def connect_ro(): pass\n", encoding="utf-8")
    (fake_git_repo / "src" / "cli.py").write_text("def main(): pass\n", encoding="utf-8")

    # 1. Old pinned pitfall card MUST beat newer normal learning cards.
    old_pinned = add_card(
        cfg,
        "Never run WAL DDL inside connect_ro.",
        tags="global,sqlite",
        title="Pinned SQLite Pitfall",
        card_type="pitfall",
        priority="pinned",
    )
    # 2. Subdirectory-anchored card boosted when cwd is src/store.
    add_card(
        cfg,
        "Always set busy_timeout on store connections.",
        tags="sqlite",
        title="Store Connection Rule",
        anchors="src/store/conn.py::connect_ro",
        local=True,
        cwd=fake_git_repo,
    )
    # 3. Drifted anchor card gets demoted and receives [anchor drifted] badge.
    drifted_card = add_card(
        cfg,
        "Old module advice whose path was deleted.",
        tags="legacy",
        title="Deleted Module Tip",
        anchors="src/removed_module.py",
        local=True,
        cwd=fake_git_repo,
    )
    # 4. Fill 10 newer normal cards so max_cards=8 would drop old_pinned without scoring.
    for i in range(10):
        add_card(
            cfg,
            f"Routine note number {i} with distinct content.",
            tags="global",
            title=f"Routine Note {i}",
            force=True,
        )

    # Backdate old_pinned in DB so updated_at is older than Routine Notes.
    rw = connect_rw(cfg.db_path)
    rw.execute(
        "UPDATE documents SET updated_at = '2024-01-01T00:00:00Z' WHERE doc_id = ?",
        (old_pinned["id"],),
    )
    rw.commit()
    rw.close()

    res = run_warmup(cfg, cwd=fake_git_repo / "src" / "store", explain=True)
    titles = [c["title"] for c in res["cards"]]
    assert len(res["cards"]) <= cfg.warmup.max_cards
    assert titles[0] == "Pinned SQLite Pitfall"
    assert "Store Connection Rule" in titles[:3]
    assert any("score=" in line for line in res["explain"])

    # Verify drifted badge renders when drifted card is within max_cards.
    res_big = run_warmup(cfg, cwd=fake_git_repo, budget=12000)
    assert "Deleted Module Tip" not in res_big["context_text"]

    # If the drifted card is high-priority, it enters top max_cards but still displays [anchor drifted].
    drifted_doc = [c for c in res_big["cards"] if c["title"] == "Deleted Module Tip"]
    assert drifted_doc == []
    edit_card(cfg, drifted_card["card_id"], priority="high")
    res_drifted = run_warmup(cfg, cwd=fake_git_repo, budget=12000)
    assert "## Deleted Module Tip [anchor drifted]" in res_drifted["context_text"]


def test_warmup_pinned_respects_max_cards_and_git_diff_boost(
    cfg: RotlessConfig,
    tmp_path: Path,
) -> None:
    repo = tmp_path / "git-real"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "alpha.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "src" / "beta.py").write_text("y = 2\n", encoding="utf-8")
    subprocess.run(["git", "init", str(repo)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, stdout=subprocess.DEVNULL)
    # Modify only src/alpha.py after initial commit.
    (repo / "src" / "alpha.py").write_text("x = 2\n", encoding="utf-8")

    # 10 pinned cards must still be capped at cfg.warmup.max_cards (8).
    for i in range(10):
        add_card(
            cfg,
            f"Pinned constraint {i}",
            tags="core",
            title=f"Pinned {i}",
            priority="pinned",
            local=True,
            cwd=repo,
            force=True,
        )
    res_cap = run_warmup(cfg, cwd=repo)
    assert len(res_cap["cards"]) == cfg.warmup.max_cards

    # Non-pinned card anchored to modified src/alpha.py gets boosted when git_diff_boost=True.
    alpha_card = add_card(
        cfg,
        "Alpha file invariant.",
        tags="core",
        title="Alpha Invariant",
        anchors="src/alpha.py",
        local=True,
        cwd=repo,
    )
    beta_card = add_card(
        cfg,
        "Beta file invariant.",
        tags="core",
        title="Beta Invariant",
        anchors="src/beta.py",
        local=True,
        cwd=repo,
    )
    res_diff = run_warmup(cfg, cwd=repo, explain=True, git_diff_boost=True)
    assert any("git_diff_boost=on" in line for line in res_diff["explain"])
    # Make alpha & beta pinned so both appear in top 8 despite the 10 seeded pinned cards.
    edit_card(cfg, alpha_card["card_id"], priority="pinned")
    edit_card(cfg, beta_card["card_id"], priority="pinned")
    res_boost = run_warmup(cfg, cwd=repo, explain=True, git_diff_boost=True)
    by_title = {c["title"]: c for c in res_boost["cards"]}
    assert by_title["Alpha Invariant"]["score"] > by_title["Beta Invariant"]["score"]
    assert "git-diff-anchor" in by_title["Alpha Invariant"]["score_reasons"]
    assert "git-diff-anchor" not in by_title["Beta Invariant"]["score_reasons"]


def test_warmup_untrusted_repo_blocks_git_diff_and_symlink_parent(
    cfg: RotlessConfig,
    tmp_path: Path,
    capsys,
) -> None:
    untrusted_repo = tmp_path / "untrusted-git"
    (untrusted_repo / ".git").mkdir(parents=True)
    (untrusted_repo / ".rotless" / "memories").mkdir(parents=True)
    (untrusted_repo / ".rotless" / "memories" / "note.md").write_text(
        '---\nid: "u1"\ntitle: "Untrusted"\ntags: ["x"]\n---\n\nUntrusted body\n',
        encoding="utf-8",
    )

    res = run_warmup(cfg, cwd=untrusted_repo, explain=True, git_diff_boost=True)
    assert any("git_diff_boost=skipped (untrusted repo)" in line for line in res["explain"])
    assert "Untrusted body" not in res["context_text"]

    # CLI --no-git-diff disables config git_diff_boost=true cleanly.
    assert main(["--home", str(cfg.data_dir), "warmup", "--cwd", str(untrusted_repo), "--no-git-diff", "--explain"]) == 0
    cli_out = capsys.readouterr().out
    assert "git_diff_boost=" not in cli_out

    # Symlinked .rotless parent directory must not leak outside files even if repo is trusted.
    outside = tmp_path / "outside-mem"
    (outside / "memories").mkdir(parents=True)
    (outside / "memories" / "secret.md").write_text(
        '---\nid: "s1"\ntitle: "Secret Outside"\ntags: ["x"]\n---\n\nShould never load.\n',
        encoding="utf-8",
    )
    sym_repo = tmp_path / "sym-trusted"
    (sym_repo / ".git").mkdir(parents=True)
    (sym_repo / ".rotless").symlink_to(outside)
    rw = connect_rw(cfg.db_path)
    trust_project(rw, sym_repo, "rk-sym", "sym-trusted")
    rw.commit()
    rw.close()
    res_sym = run_warmup(cfg, cwd=sym_repo)
    assert "Secret Outside" not in res_sym["context_text"]
