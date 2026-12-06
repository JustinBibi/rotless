"""Tests for vault mutations, CAS concurrency, instant upsert, sync cleanup, and rechunking."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from rotless.config import RotlessConfig, StorageConfig, load_config
from rotless.fs_atomic import CASConflictError, atomic_write_text, sha256_bytes
from rotless.store import connect_ro, list_registered_projects, search_fts
from rotless.sync import run_sync
from rotless.vault import DuplicateCardError, add_card, delete_card, supersede_card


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
