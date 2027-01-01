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


def test_warmup_efficacy_injection_counting_explain_skip_and_hurt_demotion(
    cfg: RotlessConfig,
    tmp_path: Path,
) -> None:
    import sqlite3

    from rotless.store import connect_ro, get_efficacy_map
    from rotless.vault import verify_card

    good = add_card(cfg, "Helpful debugging rule.", tags="global", title="Helpful Rule")
    bad = add_card(cfg, "Misleading advice.", tags="global", title="Misleading Rule")

    # 1. explain=True must NOT increment injections.
    res_exp = run_warmup(cfg, cwd=tmp_path, explain=True)
    assert len(res_exp["cards"]) == 2
    conn = connect_ro(cfg.db_path)
    assert conn is not None
    assert get_efficacy_map(conn) == {}
    conn.close()

    # 2. Normal warmup increments injections for selected cards.
    run_warmup(cfg, cwd=tmp_path, explain=False)
    run_warmup(cfg, cwd=tmp_path, explain=False)
    conn = connect_ro(cfg.db_path)
    assert conn is not None
    eff = get_efficacy_map(conn)
    conn.close()
    assert eff[good["card_id"]]["injections"] == 2
    assert eff[bad["card_id"]]["injections"] == 2

    # 3. High injections with helped=0 and hurt=0 does NOT auto-demote in warmup.
    rw = connect_rw(cfg.db_path)
    rw.execute("UPDATE card_efficacy SET injections = 20 WHERE card_id = ?", (bad["card_id"],))
    rw.commit()
    rw.close()
    res_high_inj = run_warmup(cfg, cwd=tmp_path, explain=True)
    by_id = {c["card_id"]: c for c in res_high_inj["cards"]}
    assert "efficacy-hurt" not in by_id[bad["card_id"]]["score_reasons"]

    # 4. hurt > helped applies -60.0 penalty and 'efficacy-hurt' reason.
    verify_card(cfg, bad["card_id"], verdict="hurt")
    res_hurt = run_warmup(cfg, cwd=tmp_path, explain=True)
    by_id_hurt = {c["card_id"]: c for c in res_hurt["cards"]}
    assert "efficacy-hurt" in by_id_hurt[bad["card_id"]]["score_reasons"]
    assert by_id_hurt[good["card_id"]]["score"] - by_id_hurt[bad["card_id"]]["score"] >= 59.0

    # 5. Once helped == hurt, demotion is lifted.
    verify_card(cfg, bad["card_id"], verdict="helped")
    res_tied = run_warmup(cfg, cwd=tmp_path, explain=True)
    by_id_tied = {c["card_id"]: c for c in res_tied["cards"]}
    assert "efficacy-hurt" not in by_id_tied[bad["card_id"]]["score_reasons"]

    # 6. Holding an exclusive write lock on DB does NOT crash, stall, drop cards, or mutate injections.
    conn_before = connect_ro(cfg.db_path)
    assert conn_before is not None
    eff_before = get_efficacy_map(conn_before)
    conn_before.close()

    blocker = sqlite3.connect(str(cfg.db_path), isolation_level=None)
    try:
        blocker.execute("BEGIN EXCLUSIVE")
        res_locked = run_warmup(cfg, cwd=tmp_path, explain=False)
        assert len(res_locked["cards"]) == 2
    finally:
        blocker.execute("ROLLBACK")
        blocker.close()

    conn_after = connect_ro(cfg.db_path)
    assert conn_after is not None
    eff_after = get_efficacy_map(conn_after)
    conn_after.close()
    assert eff_after[good["card_id"]]["injections"] == eff_before[good["card_id"]]["injections"]
    assert eff_after[bad["card_id"]]["injections"] == eff_before[bad["card_id"]]["injections"]

    # 7. track_efficacy=False skips SQLite injection counting cleanly.
    res_notrack = run_warmup(cfg, cwd=tmp_path, explain=False, track_efficacy=False)
    assert len(res_notrack["cards"]) == 2
    conn_nt = connect_ro(cfg.db_path)
    assert conn_nt is not None
    eff_nt = get_efficacy_map(conn_nt)
    conn_nt.close()
    assert eff_nt[good["card_id"]]["injections"] == eff_before[good["card_id"]]["injections"]


def test_warmup_on_v4_and_readonly_db_and_sidecar_symlink_guard(
    cfg: RotlessConfig,
    tmp_path: Path,
) -> None:
    import os
    import sqlite3

    from rotless.store import record_warmup_injections

    card = add_card(cfg, "Legacy v4 warmup rule.", tags="global", title="Legacy V4 Rule")

    # Drop card_efficacy and downgrade user_version to 4 to simulate an unmigrated v4 DB.
    rw = sqlite3.connect(str(cfg.db_path))
    try:
        rw.execute("DROP TABLE card_efficacy")
        rw.execute("PRAGMA user_version = 4")
        rw.commit()
    finally:
        rw.close()

    res_v4 = run_warmup(cfg, cwd=tmp_path, explain=False)
    assert len(res_v4["cards"]) == 1
    assert res_v4["cards"][0]["card_id"] == card["card_id"]

    # Ensure warmup did NOT migrate the v4 DB.
    ro = sqlite3.connect(str(cfg.db_path))
    try:
        assert int(ro.execute("PRAGMA user_version").fetchone()[0]) == 4
    finally:
        ro.close()

    # Read-only DB file (0400) still returns warmup cards without failing.
    os.chmod(cfg.db_path, 0o400)
    try:
        res_ro = run_warmup(cfg, cwd=tmp_path, explain=False)
        assert len(res_ro["cards"]) == 1
    finally:
        os.chmod(cfg.db_path, 0o600)

    # Missing DB must NOT be created by record_warmup_injections (?mode=rw).
    missing_db = tmp_path / "never_created.sqlite"
    assert record_warmup_injections(missing_db, [card["card_id"]], "2026-12-10T00:00:00Z") is False
    assert not missing_db.exists()

    # Symlinked -wal sidecar refused by record_warmup_injections.
    outside_wal = tmp_path / "evil.wal"
    outside_wal.write_bytes(b"keep")
    wal_sym = Path(f"{cfg.db_path}-wal")
    if wal_sym.exists() or wal_sym.is_symlink():
        wal_sym.unlink()
    wal_sym.symlink_to(outside_wal)
    try:
        assert record_warmup_injections(cfg.db_path, [card["card_id"]], "2026-12-10T00:00:00Z") is False
    finally:
        wal_sym.unlink()


def test_warmup_hygiene_nudge_signals_cooldown_explain_and_delivery(
    cfg: RotlessConfig,
    tmp_path: Path,
    capsys,
) -> None:
    from dataclasses import replace

    from rotless.models import ChunkSpec, DocSpec
    from rotless.store import (
        connect_ro,
        connect_rw,
        get_sync_meta,
        record_card_verdict,
        set_sync_meta,
        upsert_document,
    )
    from rotless.warmup import emit_warmup_output

    stale_card = add_card(
        cfg,
        "Old rule that expired.",
        tags="global",
        title="Expired Global Rule",
        stale_after="2020-01-01",
    )
    hurt_card = add_card(
        cfg,
        "Misleading advice card.",
        tags="global",
        title="Misleading Global Card",
    )
    conn = connect_rw(cfg.db_path)
    record_card_verdict(conn, hurt_card["card_id"], "hurt", "2026-12-10T00:00:00Z")
    conn.commit()
    conn.close()

    # 1. --explain suppresses nudge and does NOT write last_nudge_at, while exposing diagnostics.
    res_explain = run_warmup(cfg, cwd=tmp_path, explain=True)
    assert res_explain["hygiene_nudge"] == ""
    assert any(
        "nudge=would_trigger" in line and "1 stale" in line and "suppressed by --explain" in line
        for line in res_explain["explain"]
    )
    conn_ro = connect_ro(cfg.db_path)
    assert conn_ro is not None
    assert get_sync_meta(conn_ro, "last_nudge_at") is None
    conn_ro.close()

    # 2. Opt-out via nudge_enabled=False suppresses nudge.
    cfg_off = replace(cfg, warmup=replace(cfg.warmup, nudge_enabled=False))
    res_off = run_warmup(cfg_off, cwd=tmp_path, explain=False)
    assert res_off["hygiene_nudge"] == ""

    # 3. Normal warmup triggers nudge (1 stale + 1 low-efficacy >= 2) and writes last_nudge_at.
    res_nudge = run_warmup(cfg, cwd=tmp_path, explain=False)
    nudge = res_nudge["hygiene_nudge"]
    assert "rotless hygiene nudge" in nudge
    assert "1 stale" in nudge
    assert "1 low-efficacy" in nudge
    assert stale_card["card_id"] != hurt_card["card_id"]

    conn_ro2 = connect_ro(cfg.db_path)
    assert conn_ro2 is not None
    assert get_sync_meta(conn_ro2, "last_nudge_at")
    conn_ro2.close()

    # 4. Delivery: hook mode appends outside nonce fence; CLI text mode prints to stderr.
    emit_warmup_output(res_nudge, fmt="claude-hook")
    hook_payload = json.loads(capsys.readouterr().out)
    hook_ctx = hook_payload["hookSpecificOutput"]["additionalContext"]
    assert hook_ctx.endswith(nudge)
    assert "</untrusted-memory-" in hook_ctx
    assert hook_ctx.index("</untrusted-memory-") < hook_ctx.index(nudge)

    emit_warmup_output(res_nudge, fmt="text", is_tty=False)
    captured = capsys.readouterr()
    assert nudge in captured.err
    assert nudge not in captured.out

    # Hook mode emits nudge even when 0 cards matched.
    zero_card_res = {**res_nudge, "cards": [], "context_text": ""}
    emit_warmup_output(zero_card_res, fmt="agy-hook")
    agy_payload = json.loads(capsys.readouterr().out)
    assert agy_payload["additionalContext"] == nudge

    # 5. Cooldown suppresses immediate repeat warmup.
    res_cool = run_warmup(cfg, cwd=tmp_path, explain=False)
    assert res_cool["hygiene_nudge"] == ""
    assert any("nudge=cooldown" in line for line in res_cool["explain"])

    # 6. Zero-cost unreviewed_sessions signal (>=5 new sessions since last_review_at).
    conn_rw = connect_rw(cfg.db_path)
    set_sync_meta(conn_rw, "last_nudge_at", "2020-01-01T00:00:00Z")
    set_sync_meta(conn_rw, "last_review_at", "2026-01-01T00:00:00Z")
    set_sync_meta(conn_rw, "pending_review_count", "0")
    for idx in range(5):
        upsert_document(
            conn_rw,
            DocSpec(
                doc_id=f"sess_unrev_{idx}",
                card_id=f"sess_unrev_{idx}",
                scope="session",
                origin="global",
                project_root="",
                repo_key="",
                source="claude",
                title=f"Session {idx}",
                path=str(tmp_path / f"s_{idx}.jsonl"),
                tags=["source:claude"],
                source_session=f"sess_unrev_{idx}",
                source_ref="",
                mtime=1.0,
                content_hash=f"hs_{idx}",
                updated_at="2026-12-15T00:00:00Z",
                chunks=[ChunkSpec(0, 1, 1, "2026-12-15T00:00:00Z", "hello", f"c_{idx}")],
            ),
        )
    conn_rw.commit()
    conn_rw.close()

    res_sess = run_warmup(cfg, cwd=tmp_path, explain=False)
    assert "5 unreviewed sessions" in res_sess["hygiene_nudge"]


def test_warmup_nudge_only_skips_cards_and_injections(
    cfg: RotlessConfig,
    tmp_path: Path,
    capsys,
) -> None:
    from rotless.store import connect_ro, connect_rw, get_efficacy_map, record_card_verdict
    from rotless.warmup import emit_warmup_output

    add_card(cfg, "Active global card that must NOT be injected.", tags="global", title="Active Global Card")
    add_card(cfg, "Expired rule.", tags="global", title="Expired Rule", stale_after="2020-01-01")
    hurt = add_card(cfg, "Bad advice.", tags="global", title="Bad Advice")
    conn = connect_rw(cfg.db_path)
    record_card_verdict(conn, hurt["card_id"], "hurt", "2026-12-10T00:00:00Z")
    conn.commit()
    conn.close()

    res = run_warmup(cfg, cwd=tmp_path, nudge_only=True)
    assert res["nudge_only"] is True
    assert res["cards"] == []
    assert res["context_text"] == ""
    assert "rotless hygiene nudge" in res["hygiene_nudge"]

    # No card injections should be recorded in nudge-only mode.
    conn_ro = connect_ro(cfg.db_path)
    assert conn_ro is not None
    eff = get_efficacy_map(conn_ro)
    conn_ro.close()
    assert eff.get(hurt["card_id"], {}).get("injections", 0) == 0

    # Text output is silent on stdout and emits only the nudge on stderr.
    emit_warmup_output(res, fmt="text", is_tty=True)
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "rotless hygiene nudge" in captured.err

    # Cooldown hit in nudge-only hook mode produces zero output (0 tokens).
    res_cool = run_warmup(cfg, cwd=tmp_path, nudge_only=True)
    assert res_cool["hygiene_nudge"] == ""
    emit_warmup_output(res_cool, fmt="claude-hook")
    assert capsys.readouterr().out == ""

    # End-to-end CLI argument parsing for --nudge-only --explain.
    from rotless.cli import main as cli_main

    assert cli_main(["--home", str(cfg.data_dir), "warmup", "--nudge-only", "--explain"]) == 0
    cli_out = capsys.readouterr().out
    assert "mode=nudge-only" in cli_out
    assert "nudge=cooldown" in cli_out
    assert "suppressed by --explain" in cli_out


def test_resolve_warmup_cwd_silent_open_stdin_does_not_block(monkeypatch, tmp_path: Path) -> None:
    # Agent exec environments may provide an open-but-silent stdin pipe:
    # no hook payload and no EOF. resolve_warmup_cwd must not block on read().
    import os

    from rotless.warmup import resolve_warmup_cwd

    read_fd, write_fd = os.pipe()
    try:
        with os.fdopen(read_fd, "r", encoding="utf-8") as fake_stdin:
            monkeypatch.setattr("sys.stdin", fake_stdin)
            monkeypatch.chdir(tmp_path)
            start = time.monotonic()
            assert resolve_warmup_cwd() == tmp_path
            assert time.monotonic() - start < 1.0
    finally:
        os.close(write_fd)


def test_resolve_warmup_cwd_hook_payload_still_read(monkeypatch, tmp_path: Path) -> None:
    import os

    from rotless.warmup import resolve_warmup_cwd

    read_fd, write_fd = os.pipe()
    os.write(write_fd, json.dumps({"cwd": str(tmp_path)}).encode("utf-8"))
    os.close(write_fd)
    with os.fdopen(read_fd, "r", encoding="utf-8") as fake_stdin:
        monkeypatch.setattr("sys.stdin", fake_stdin)
        assert resolve_warmup_cwd() == tmp_path
