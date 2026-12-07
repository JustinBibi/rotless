"""Tests for rotless edit (interactive & non-interactive), archive/unarchive, and anchor/priority writes."""

from __future__ import annotations

import io
import json
import os
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from rotless.cli import main
from rotless.config import RotlessConfig
from rotless.fs_atomic import file_lock
from rotless.lint import run_lint
from rotless.store import connect_ro, search_fts
from rotless.text_utils import parse_frontmatter
from rotless.vault import add_card, archive_card, edit_card, promote_card
from rotless.warmup import run_warmup


def test_edit_non_interactive_fields_and_verified_at_policy(
    cfg: RotlessConfig,
) -> None:
    created = add_card(
        cfg,
        "Initial rule body.",
        tags="sqlite",
        title="Original title",
        priority="high",
        anchors="src/app.py",
        verified=True,
    )
    future_now = datetime.now(timezone.utc) + timedelta(seconds=5)

    # Non-interactive edit without --verify preserves verified_at and sets needs_verify=True.
    res1 = edit_card(
        cfg,
        created["card_id"],
        title="Updated title",
        add_tags="concurrency",
        remove_tags="sqlite",
        add_anchors="src/db.py::connect_ro",
        priority="pinned",
        stale_after="2099-01-01",
        now=future_now,
    )
    assert res1["changed"] is True
    assert res1["needs_verify"] is True
    assert res1["priority"] == "pinned"
    assert res1["anchors"] == ["src/app.py", "src/db.py::connect_ro"]

    # Repeated identical non-interactive flags must be a no-op (changed=False) and keep verified_at intact.
    noop = edit_card(cfg, created["card_id"], title="Updated title", priority="pinned")
    assert noop["changed"] is False
    assert set(noop.keys()) == set(res1.keys())

    meta, body = parse_frontmatter(Path(created["path"]).read_text(encoding="utf-8"))
    assert meta["title"] == "Updated title"
    assert "concurrency" in meta["tags"]
    assert "sqlite" not in meta["tags"]
    assert meta["priority"] == "pinned"
    assert meta["stale_after"] == "2099-01-01"
    assert body.strip() == "Initial rule body."
    # Because verified_at < updated_at, lint flags stale_verifications.
    assert len(run_lint(cfg)["stale_verifications"]) == 1

    # Non-interactive edit WITH --verify refreshes verified_at and clears lint issue.
    res2 = edit_card(
        cfg,
        created["card_id"],
        content="Updated body text.",
        verify=True,
        now=future_now + timedelta(seconds=2),
    )
    assert res2["changed"] is True
    assert res2["needs_verify"] is False
    assert run_lint(cfg)["stale_verifications"] == []

    # Verify SQLite index was updated.
    ro = connect_ro(cfg.db_path)
    assert ro is not None
    hits = search_fts(ro, "Updated body", scope="memory")
    ro.close()
    assert len(hits) == 1
    assert hits[0]["priority"] == "pinned"
    assert hits[0]["anchors"] == ["src/app.py", "src/db.py::connect_ro"]


def test_edit_interactive_refreshes_verified_and_project_fail_closed(
    cfg: RotlessConfig,
    fake_git_repo: Path,
) -> None:
    proj_card = add_card(
        cfg,
        "Clean project rule.",
        tags="ci",
        local=True,
        cwd=fake_git_repo,
        verified=True,
    )
    orig_text = Path(proj_card["path"]).read_text(encoding="utf-8")

    # Unchanged text returns changed=False with uniform schema keys.
    noop = edit_card(cfg, proj_card["card_id"], interactive=True, editor_fn=lambda txt: txt)
    assert noop["changed"] is False
    assert "card_id" in noop and "priority" in noop and "anchors" in noop

    # Injecting a workstation path or secret in a project card must fail closed.
    with pytest.raises(ValueError, match="Refusing edit on project card"):
        edit_card(
            cfg,
            proj_card["card_id"],
            interactive=True,
            editor_fn=lambda txt: txt.replace("Clean project rule.", "Read /Users/alice/.env"),
        )
    assert Path(proj_card["path"]).read_text(encoding="utf-8") == orig_text

    # Valid interactive edit refreshes verified_at automatically on already-verified cards.
    ok = edit_card(
        cfg,
        proj_card["card_id"],
        interactive=True,
        editor_fn=lambda txt: txt.replace("Clean project rule.", "Always run pytest -q."),
        now=datetime.now(timezone.utc) + timedelta(seconds=5),
    )
    assert ok["changed"] is True
    assert ok["needs_verify"] is False
    assert run_lint(cfg, local_only=True, cwd=fake_git_repo)["stale_verifications"] == []


def test_edit_cli_editor_lock_release_scalar_and_security_guards(
    cfg: RotlessConfig,
    fake_git_repo: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
) -> None:
    # 1. add_card --local must block secret/path in title and non-space path prefixes.
    with pytest.raises(ValueError, match="Refusing --local write"):
        add_card(cfg, "Safe body", title="Path /Users/alice/secret", local=True, cwd=fake_git_repo)
    with pytest.raises(ValueError, match="Refusing --local write"):
        add_card(cfg, "ENV=/Users/alice/.env", tags="ci", local=True, cwd=fake_git_repo)

    # 2. CLI edit with --content - and --verify on expired stale_after.
    exp_card = add_card(
        cfg,
        "Original body.",
        tags="global",
        title="CLI Edit Card",
        stale_after="2020-01-01",
    )
    with pytest.raises(ValueError, match="expired stale_after"):
        edit_card(cfg, exp_card["card_id"], verify=True)

    monkeypatch.setattr("sys.stdin", io.StringIO("Updated via stdin.\n"))
    rc = main(
        [
            "--home",
            str(cfg.data_dir),
            "edit",
            exp_card["card_id"],
            "--content",
            "-",
            "--clear-stale",
            "--verify",
            "--json",
        ]
    )
    assert rc == 0
    cli_payload = json.loads(capsys.readouterr().out)
    assert cli_payload["changed"] is True
    assert cli_payload["verified_at"] != ""

    # 3. Hand-edited scalar anchors/tags string must not be split into characters by --add-anchor.
    p = Path(exp_card["path"])
    raw_card = p.read_text(encoding="utf-8")
    p.write_text(
        raw_card.replace("\nstatus:", '\nanchors: "src/one.py"\nstatus:').replace(
            'tags: ["global"]', 'tags: "global"'
        ),
        encoding="utf-8",
    )
    merged = edit_card(cfg, exp_card["card_id"], add_anchors="src/two.py")
    assert merged["anchors"] == ["src/one.py", "src/two.py"]

    # 4. Real $EDITOR subprocess must NOT hold sync_lock_path while editing.
    editor_script = tmp_path / "fake_editor.py"
    editor_script.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "from pathlib import Path\n"
        "p = Path(sys.argv[1])\n"
        "txt = p.read_text(encoding='utf-8')\n"
        "p.write_text(txt.replace('Updated via stdin.', 'Edited by external editor.'), encoding='utf-8')\n",
        encoding="utf-8",
    )
    os.chmod(editor_script, stat.S_IRWXU)
    monkeypatch.setenv("EDITOR", str(editor_script))

    def _editor_checking_lock(initial_text: str) -> str | None:
        # Lock must be acquirable right now without blocking while editor runs.
        with file_lock(cfg.sync_lock_path, timeout_sec=0.1):
            pass
        from rotless.fs_atomic import launch_temp_editor

        return launch_temp_editor(initial_text)

    res_ed = edit_card(cfg, exp_card["card_id"], interactive=True, editor_fn=_editor_checking_lock)
    assert res_ed["changed"] is True
    assert "Edited by external editor." in Path(exp_card["path"]).read_text(encoding="utf-8")


def test_archive_and_unarchive_lifecycle_and_promote_anchors(
    cfg: RotlessConfig,
    fake_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
) -> None:
    card = add_card(
        cfg,
        "Temporary migration rule.",
        tags="global,migration",
        title="Migration rule",
        verified=True,
    )
    active_peer = add_card(
        cfg,
        "Temporary migration rule active peer.",
        tags="global,migration",
        title="Migration rule peer",
        force=True,
    )
    stale_card = add_card(
        cfg,
        "Expired migration workaround.",
        tags="global,migration",
        title="Expired migration workaround",
        stale_after="2020-01-01",
        force=True,
    )
    assert "Migration rule" in run_warmup(cfg)["context_text"]
    assert len(run_lint(cfg)["stale_notes"]) == 1

    # Archive excludes from warmup, skips lint staleness, and demotes in search (0.4x).
    arch = archive_card(cfg, card["card_id"])
    archive_card(cfg, stale_card["card_id"])
    assert arch["changed"] is True
    assert arch["status"] == "archived"
    warm_after = run_warmup(cfg)["context_text"]
    assert "## Migration rule\n" not in warm_after
    assert "Temporary migration rule." not in warm_after
    assert run_lint(cfg)["stale_notes"] == []

    ro = connect_ro(cfg.db_path)
    assert ro is not None
    search_hits = {h["doc_id"]: h for h in search_fts(ro, "migration rule", scope="memory")}
    ro.close()
    assert search_hits[card["id"]]["score"] < search_hits[active_peer["id"]]["score"]

    # Idempotent archive returns changed=False.
    assert archive_card(cfg, card["card_id"])["changed"] is False

    # CLI unarchive restores card back to stable and warns needs_verify for verified card.
    monkeypatch.setenv("ROTLESS_HOME", str(cfg.data_dir))
    assert main(["--home", str(cfg.data_dir), "archive", card["card_id"], "--unarchive", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "stable"
    assert payload["changed"] is True
    assert payload["needs_verify"] is True

    with pytest.raises(ValueError, match="not archived"):
        archive_card(cfg, card["card_id"], unarchive=True)

    # promote_card preserves anchors and priority cleanly.
    src_global = add_card(
        cfg,
        "Shared architecture invariant.",
        tags="arch",
        title="Shared Invariant",
        priority="high",
        anchors="src/core.py",
    )
    prom = promote_card(cfg, src_global["card_id"], cwd=fake_git_repo, apply=True)
    assert prom["applied"] is True
    prom_meta, _ = parse_frontmatter(Path(prom["target_path"]).read_text(encoding="utf-8"))
    assert prom_meta["priority"] == "high"
    assert prom_meta["anchors"] == ["src/core.py"]
