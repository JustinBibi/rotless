"""Tests for vault mutations, CAS concurrency, instant upsert, sync cleanup, and rechunking."""

from __future__ import annotations

import shutil
from datetime import datetime, timezone
from pathlib import Path

import pytest

from rotless.config import RotlessConfig, StorageConfig, load_config
from rotless.fs_atomic import CASConflictError, atomic_write_text, sha256_bytes
from rotless.store import connect_ro, list_registered_projects, search_fts
from rotless.sync import maybe_auto_sync, run_sync
from rotless.vault import DuplicateCardError, add_card, delete_card, promote_card, supersede_card, verify_card


def test_add_card_instant_upsert_and_duplicate_guard(cfg: RotlessConfig) -> None:
    res = add_card(cfg, "Always close SQLite connections in finally blocks.", tags="python,sqlite", verified=True)
    assert res["origin"] == "global"

    # Immediately searchable without separate sync.
    conn = connect_ro(cfg.db_path)
    assert conn is not None
    hits = search_fts(conn, "SQLite connections", scope="memory")
    conn.close()
    assert len(hits) == 1

    with pytest.raises(DuplicateCardError):
        add_card(cfg, "Always close SQLite connections in finally blocks.", tags="python,sqlite")


def test_supersede_one_step_and_cas_conflict(cfg: RotlessConfig, tmp_path: Path) -> None:
    old = add_card(cfg, "Old retry rule: sleep 1s.", tags="retry")
    old_path = Path(old["path"])

    # Dry-run must not mutate file.
    dry = supersede_card(cfg, old["card_id"], new_content="New retry rule: exponential backoff.", apply=False)
    assert not dry["applied"]
    assert "superseded" in dry["diff"]

    applied = supersede_card(cfg, old["card_id"], new_content="New retry rule: exponential backoff.", apply=True)
    assert applied["applied"]
    assert "superseded" in old_path.read_text(encoding="utf-8")

    # Verify CAS conflict throws if SHA mismatches.
    cur_sha = sha256_bytes(old_path.read_bytes())
    atomic_write_text(old_path, old_path.read_text(encoding="utf-8") + "\n# edit\n", expected_sha256=cur_sha)
    with pytest.raises(CASConflictError):
        atomic_write_text(old_path, "stale overwrite", expected_sha256=cur_sha)


def test_sync_cleans_missing_repo_and_rechunks_on_config_change(
    rotless_home: Path,
    fake_git_repo: Path,
) -> None:
    cfg = load_config(rotless_home)
    add_card(cfg, "Local repo rule: run ruff before push.", tags="ci", local=True, cwd=fake_git_repo)
    run_sync(cfg, scope="memory")

    # Delete repository directory and verify sync prunes stale registration & docs.
    shutil.rmtree(fake_git_repo)
    res = run_sync(cfg, scope="memory")
    assert res["scopes"]["memory"]["missing_projects"] == 1
    conn = connect_ro(cfg.db_path)
    assert conn is not None
    assert list_registered_projects(conn, trusted_only=True) == []
    conn.close()

    # Global card rechunks when chunk_chars changes.
    add_card(cfg, "Word " * 220, tags="chunking", title="Long memory card")
    cfg_small = RotlessConfig(
        config_path=cfg.config_path,
        data_dir=cfg.data_dir,
        storage=StorageConfig(chunk_chars=250, chunk_overlap=30),
    )
    sync_res = run_sync(cfg_small, scope="memory")
    assert sync_res["scopes"]["memory"]["updated"] >= 1


def test_delete_card_cleans_disk_and_index(cfg: RotlessConfig) -> None:
    res = add_card(cfg, "Temporary card to remove.", tags="tmp")
    fpath = Path(res["path"])
    assert fpath.is_file()
    delete_card(cfg, res["card_id"])
    assert not fpath.exists()
    conn = connect_ro(cfg.db_path)
    assert conn is not None
    assert search_fts(conn, "Temporary card", scope="memory") == []
    conn.close()


def test_maybe_auto_sync_detects_deleted_project_file(cfg: RotlessConfig, fake_git_repo: Path) -> None:
    added = add_card(cfg, "Project note to unlink.", tags="ci", local=True, cwd=fake_git_repo)
    assert maybe_auto_sync(cfg, scope="memory", cwd=fake_git_repo) is False

    Path(added["path"]).unlink()
    assert maybe_auto_sync(cfg, scope="memory", cwd=fake_git_repo) is True

    conn = connect_ro(cfg.db_path)
    assert conn is not None
    assert search_fts(conn, "Project note to unlink", scope="memory") == []
    conn.close()


def test_verify_card_and_expired_stale_guard(cfg: RotlessConfig) -> None:
    fixed_now = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
    card = add_card(cfg, "Check stale guard.", tags="ci", stale_after="2026-12-01")

    with pytest.raises(ValueError, match="expired stale_after"):
        verify_card(cfg, card["card_id"], now=fixed_now)

    with pytest.raises(ValueError, match="at most one"):
        verify_card(cfg, card["card_id"], extend_days=10, clear_stale=True, now=fixed_now)

    extended = verify_card(cfg, card["card_id"], extend_days=30, now=fixed_now)
    assert extended["stale_after"] == "2027-01-05"
    assert extended["verified_at"] == "2026-12-06T12:00:00Z"

    cleared = verify_card(cfg, card["card_id"], clear_stale=True, now=fixed_now)
    assert cleared["stale_after"] == ""

    sup = supersede_card(cfg, card["card_id"], new_content="Replacement card.", apply=True)
    assert sup["applied"]
    with pytest.raises(ValueError, match="superseded"):
        verify_card(cfg, card["card_id"], now=fixed_now)


def test_promote_card_dry_run_move_keep_global_and_fail_closed(
    cfg: RotlessConfig,
    fake_git_repo: Path,
) -> None:
    unsafe = add_card(cfg, "Read config at /Users/alice/secret/app.env", tags="global,sample-repo")
    with pytest.raises(ValueError, match="Refusing promote"):
        promote_card(cfg, unsafe["card_id"], cwd=fake_git_repo, apply=True)

    personal = add_card(
        cfg,
        "Run ruff check before tagging.",
        tags="ci,project:sample-repo",
        title="Pre-tag ruff rule",
        verified=True,
    )
    old_path = Path(personal["path"])

    dry = promote_card(cfg, personal["card_id"], cwd=fake_git_repo, apply=False)
    assert not dry["applied"]
    assert dry["mode"] == "move"
    assert old_path.is_file()
    assert not Path(dry["target_path"]).exists()

    moved = promote_card(cfg, personal["card_id"], cwd=fake_git_repo, apply=True)
    assert moved["applied"]
    assert moved["new_card_id"] == personal["card_id"]
    assert not old_path.exists()
    target_text = Path(moved["target_path"]).read_text(encoding="utf-8")
    assert "project:sample-repo" not in target_text

    # Test --keep-global mode supersedes the original global card cleanly.
    second = add_card(cfg, "Pin GitHub Action SHAs.", tags="ci,security", title="Pin Action SHAs")
    kept = promote_card(cfg, second["card_id"], cwd=fake_git_repo, keep_global=True, apply=True)
    assert kept["applied"]
    assert kept["mode"] == "keep_global"
    assert kept["new_card_id"] != second["card_id"]
    assert Path(second["path"]).is_file()
    assert 'status: "superseded"' in Path(second["path"]).read_text(encoding="utf-8")


def test_cli_v02_subcommands_end_to_end(
    cfg: RotlessConfig,
    fake_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
) -> None:
    import json

    from rotless.cli import main

    monkeypatch.chdir(fake_git_repo)
    assert main(["--home", str(cfg.data_dir), "lint", "--apply"]) == 2
    capsys.readouterr()

    assert main(["--home", str(cfg.data_dir), "add", "CLI verify & promote check.", "--tags", "ci", "--json"]) == 0
    added = json.loads(capsys.readouterr().out)

    assert main(["--home", str(cfg.data_dir), "verify", added["card_id"], "--extend", "60", "--json"]) == 0
    ver = json.loads(capsys.readouterr().out)
    assert ver["stale_after"]

    assert main(["--home", str(cfg.data_dir), "promote", added["card_id"], "--json"]) == 0
    dry_prom = json.loads(capsys.readouterr().out)
    assert not dry_prom["applied"]

    assert main(["--home", str(cfg.data_dir), "promote", added["card_id"], "--apply", "--json"]) == 0
    app_prom = json.loads(capsys.readouterr().out)
    assert app_prom["applied"]

    assert main(["--home", str(cfg.data_dir), "search", "CLI verify", "--scope", "memory", "--no-sync", "--all-chunks", "--json"]) == 0
    sr = json.loads(capsys.readouterr().out)
    assert sr["total"] == 1
    assert sr["results"][0]["card_id"] == added["card_id"]

    assert main(["--home", str(cfg.data_dir), "lint", "--fix", "--apply", "--json"]) == 0
    lr = json.loads(capsys.readouterr().out)
    assert lr["report"]["is_healthy"]


def test_add_local_allows_in_repo_workstation_ref_and_blocks_external(
    cfg: RotlessConfig,
    tmp_path: Path,
) -> None:
    # Build a repo under a /Users/...-like path prefix using monkeypatch or real repo root check:
    # Even on tmp_path, a /Users/... symlink or fake prefix is tested via _is_inside_project / realpath:
    users_like_repo = tmp_path / "Users" / "dev" / "repo"
    (users_like_repo / ".git").mkdir(parents=True)
    in_repo_file = users_like_repo / "src" / "app.py"
    in_repo_file.parent.mkdir(parents=True)
    in_repo_file.write_text("print('ok')\n", encoding="utf-8")

    # Simulate /Users/... source_ref inside repo by testing _relativize_ref and add_card inside repo.
    res = add_card(
        cfg,
        "Always close handles.",
        tags="python",
        local=True,
        cwd=users_like_repo,
        source_ref=str(in_repo_file),
    )
    assert "source_ref: \"src/app.py\"" in Path(res["path"]).read_text(encoding="utf-8")

    with pytest.raises(ValueError, match="Refusing --local write"):
        add_card(
            cfg,
            "Clean body.",
            tags="python",
            local=True,
            cwd=users_like_repo,
            source_ref="/Users/alice/other-repo/secret.py",
        )


def test_promote_preserves_custom_fm_refreshes_verified_and_rolls_back_on_error(
    cfg: RotlessConfig,
    fake_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from rotless.lint import run_lint

    card = add_card(cfg, "Verified custom rule.", tags="ci", verified=True)
    gpath = Path(card["path"])
    raw = gpath.read_text(encoding="utf-8")
    gpath.write_text(raw.replace('status: "stable"', 'status: "stable"\ncustom_ext: "keep-me"'), encoding="utf-8")
    run_sync(cfg, scope="memory")

    # Simulate CAS conflict right before deleting old global file; target_path must be rolled back!
    import rotless.vault as vault_mod

    orig_delete = vault_mod.delete_document

    def _boom(*_args, **_kwargs):
        raise RuntimeError("simulated mid-promote DB failure")

    monkeypatch.setattr(vault_mod, "delete_document", _boom)
    with pytest.raises(RuntimeError, match="simulated mid-promote"):
        promote_card(cfg, card["card_id"], cwd=fake_git_repo, apply=True)
    monkeypatch.setattr(vault_mod, "delete_document", orig_delete)
    assert list((fake_git_repo / ".rotless" / "memories").glob("*.md")) == []

    promoted = promote_card(cfg, card["card_id"], cwd=fake_git_repo, apply=True)
    target_text = Path(promoted["target_path"]).read_text(encoding="utf-8")
    assert 'custom_ext: "keep-me"' in target_text
    assert run_lint(cfg)["is_healthy"]


def test_maybe_auto_sync_detects_branch_swap_with_same_count_and_older_mtime(
    cfg: RotlessConfig,
    fake_git_repo: Path,
) -> None:
    import os

    added = add_card(cfg, "xylophone rule.", tags="ci", local=True, cwd=fake_git_repo, title="xylophone")
    old_file = Path(added["path"])
    old_mtime = old_file.stat().st_mtime

    # Replace with a different filename having an OLDER mtime (same file count = 1).
    swapped = old_file.with_name("2025-01-01_quicksilver_11112222.md")
    swapped.write_text(
        '---\nid: "11112222-3333-4444-5555-666677778888"\ntitle: "quicksilver"\ntags: ["ci"]\nstatus: "stable"\n---\n\nquicksilver rule.\n',
        encoding="utf-8",
    )
    os.utime(swapped, (old_mtime - 100.0, old_mtime - 100.0))
    old_file.unlink()

    assert maybe_auto_sync(cfg, scope="memory", cwd=fake_git_repo) is True
    conn = connect_ro(cfg.db_path)
    assert conn is not None
    assert search_fts(conn, "quicksilver", scope="memory")
    assert search_fts(conn, "xylophone", scope="memory") == []
    conn.close()
