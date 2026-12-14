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


def test_decoupled_memories_dir_config_permissions_and_symlink_rejection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import os
    import stat

    from rotless.config import ensure_memories_dir

    fake_home = tmp_path / "user_home"
    fake_home.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(fake_home))

    rot_home = tmp_path / "rotless_home"
    rot_home.mkdir(mode=0o700)
    cfg_path = rot_home / "config.toml"

    # 1. Tilde path expands cleanly and preserves existing 0755 permissions on custom dir.
    custom_vault = fake_home / "synced-memories"
    custom_vault.mkdir(mode=0o755)
    os.chmod(custom_vault, 0o755)  # noqa: S103
    cfg_path.write_text('[storage]\nmemories_dir = "~/synced-memories"\n', encoding="utf-8")
    os.chmod(cfg_path, 0o600)

    cfg = load_config(rot_home)
    assert cfg.is_custom_memories_dir is True
    assert cfg.memories_dir == custom_vault
    assert ensure_memories_dir(cfg) == custom_vault
    assert stat.S_IMODE(custom_vault.stat().st_mode) == 0o755

    # Cards write into custom_vault while SQLite index & lock remain in data_dir.
    added = add_card(cfg, "Decoupled vault rule.", tags="global", title="Decoupled card")
    card_path = Path(added["path"])
    assert card_path.parent == custom_vault
    assert cfg.db_path.parent == rot_home
    assert cfg.sync_lock_path.parent == rot_home
    assert stat.S_IMODE(custom_vault.stat().st_mode) == 0o755

    # 2. Missing custom dir is created with 0700.
    missing_vault = tmp_path / "new-custom-vault"
    cfg_path.write_text(f'[storage]\nmemories_dir = "{missing_vault}"\n', encoding="utf-8")
    cfg_new = load_config(rot_home)
    assert cfg_new.is_custom_memories_dir is True
    ensure_memories_dir(cfg_new)
    assert missing_vault.is_dir()
    assert stat.S_IMODE(missing_vault.stat().st_mode) == 0o700

    # 3. Relative path rejected with loud stderr warning and falls back to data_dir/memories.
    cfg_path.write_text('[storage]\nmemories_dir = "relative/memories"\n', encoding="utf-8")
    capsys.readouterr()
    cfg_rel = load_config(rot_home)
    err = capsys.readouterr().err
    assert "must be an absolute path" in err
    assert cfg_rel.is_custom_memories_dir is False
    assert cfg_rel.memories_dir == rot_home / "memories"

    # 4. Symlink root refused across ensure_memories_dir, add_card, delete_card, and sync.
    real_target = tmp_path / "real_target"
    real_target.mkdir(mode=0o700)
    (real_target / "seed.md").write_text(
        '---\nid: "sym-seed"\ntitle: "Symlink Seed"\ntags: ["global"]\n---\n\nShould not sync.\n',
        encoding="utf-8",
    )
    sym_vault = tmp_path / "sym-memories"
    sym_vault.symlink_to(real_target)
    cfg_path.write_text(f'[storage]\nmemories_dir = "{sym_vault}"\n', encoding="utf-8")
    cfg_sym = load_config(rot_home)
    with pytest.raises(OSError, match="Refusing symlink"):
        ensure_memories_dir(cfg_sym)
    with pytest.raises(OSError, match="Refusing symlink"):
        add_card(cfg_sym, "Blocked write.", tags="global")
    with pytest.raises(OSError, match="Refusing symlink root"):
        delete_card(cfg_sym, added["card_id"])
    assert card_path.is_file()

    # Sync with symlinked memories_dir warns and preserves existing global docs instead of wiping index.
    sync_warns: list[str] = []
    sync_res = run_sync(cfg_sym, scope="memory", force=True, warn=sync_warns.append)
    assert sync_res["scopes"]["memory"]["updated"] == 0
    assert sync_res["scopes"]["memory"]["removed"] == 0
    assert any("symlink root" in w for w in sync_warns)

    # 5. status and init with custom 0755 memories_dir preserve permissions and report vault path.
    from rotless.cli import main

    cfg_path.write_text('[storage]\nmemories_dir = "~/synced-memories"\n', encoding="utf-8")
    os.chmod(cfg_path, 0o600)
    assert main(["--home", str(rot_home), "init", "-y"]) == 0
    capsys.readouterr()
    assert stat.S_IMODE(custom_vault.stat().st_mode) == 0o755

    assert main(["--home", str(rot_home), "status"]) == 0
    st_text = capsys.readouterr().out
    assert str(custom_vault) in st_text

    import json as _json

    assert main(["--home", str(rot_home), "status", "--json"]) == 0
    st_json = _json.loads(capsys.readouterr().out)
    assert st_json["memories_dir"] == str(custom_vault)


def test_collect_memories_permission_error_preserves_global_docs(
    cfg: RotlessConfig,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import rotless.sources as sources_mod

    added = add_card(cfg, "Protected global rule.", tags="global", title="Protected Global")

    def _deny_scandir(_path: Path):
        raise PermissionError("simulated EACCES")

    monkeypatch.setattr(sources_mod.os, "scandir", _deny_scandir)
    warns: list[str] = []
    res = run_sync(cfg, scope="memory", warn=warns.append)
    assert res["scopes"]["memory"]["removed"] == 0
    assert any("permission error" in w for w in warns)

    conn = connect_ro(cfg.db_path)
    assert conn is not None
    assert search_fts(conn, "Protected global rule", scope="memory")
    conn.close()
    assert Path(added["path"]).is_file()


def test_schema_v4_to_v5_migration_and_multistep_indexed_schema_version(
    cfg: RotlessConfig,
    tmp_path: Path,
) -> None:
    import sqlite3

    from rotless.store import (
        SCHEMA_VERSION,
        connect_rw,
        get_sync_meta,
        has_efficacy_table,
    )

    # 1. Real v4 -> v5 connect_rw migration upgrades user_version=5 and creates card_efficacy.
    v4_db = tmp_path / "upgrade_v4.sqlite"
    c4 = sqlite3.connect(str(v4_db))
    c4.execute("PRAGMA user_version = 4")
    c4.execute("CREATE TABLE sync_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    # Simulate prior v2 -> v4 upgrade that has not yet been reindexed by sync.
    c4.execute("INSERT INTO sync_meta(key, value) VALUES ('indexed_schema_version', '2')")
    c4.commit()
    c4.close()

    rw = connect_rw(v4_db)
    try:
        assert int(rw.execute("PRAGMA user_version").fetchone()[0]) == SCHEMA_VERSION == 5
        assert has_efficacy_table(rw) is True
        # Multi-step v2 -> v4 -> v5 must preserve the lower '2' marker so aliases reindex still triggers.
        assert get_sync_meta(rw, "indexed_schema_version") == "2"
    finally:
        rw.close()

    # 2. Non-memory scoped sync (scope='session') must NOT clobber pending indexed_schema_version='2'.
    add_card(cfg, "Legacy alias card.", tags="global", aliases=["legacy-tok"])
    rw2 = connect_rw(cfg.db_path)
    try:
        rw2.execute(
            "INSERT INTO sync_meta(key, value) VALUES ('indexed_schema_version', '2') "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value"
        )
        rw2.commit()
    finally:
        rw2.close()

    run_sync(cfg, scope="session")
    ro = connect_ro(cfg.db_path)
    assert ro is not None
    assert get_sync_meta(ro, "indexed_schema_version") == "2"
    ro.close()

    run_sync(cfg, scope="memory")
    ro2 = connect_ro(cfg.db_path)
    assert ro2 is not None
    assert get_sync_meta(ro2, "indexed_schema_version") == str(SCHEMA_VERSION)
    ro2.close()

    # 3. connect_rw refuses symlinked -wal and -shm sidecars.
    outside_wal = tmp_path / "outside.wal"
    outside_wal.write_bytes(b"keep")
    wal_sym = Path(f"{cfg.db_path}-wal")
    if wal_sym.exists() or wal_sym.is_symlink():
        wal_sym.unlink()
    wal_sym.symlink_to(outside_wal)
    try:
        with pytest.raises(OSError, match="Refusing symlink database"):
            connect_rw(cfg.db_path)
    finally:
        wal_sym.unlink()


def test_supersede_confinement_demoted_guards_and_verify_demoted_verdicts(
    cfg: RotlessConfig,
    tmp_path: Path,
) -> None:
    import sqlite3

    from rotless.models import ChunkSpec, DocSpec
    from rotless.store import connect_rw, upsert_document
    from rotless.vault import archive_card

    active = add_card(cfg, "Active card content.", tags="global", title="Active Card")
    other = add_card(cfg, "Replacement card content.", tags="global", title="Other Card")

    # 1. Archiving 'other' blocks superseding 'active' by 'other', and blocks hurt/no_effect verdicts on 'other'.
    archive_card(cfg, other["card_id"])
    with pytest.raises(ValueError, match="archived"):
        supersede_card(cfg, active["card_id"], by_id=other["card_id"], apply=True)
    with pytest.raises(ValueError, match="archived"):
        verify_card(cfg, other["card_id"], verdict="hurt")
    with pytest.raises(ValueError, match="archived"):
        verify_card(cfg, other["card_id"], verdict="no_effect")

    # 2. Cannot supersede an already-archived card.
    with pytest.raises(ValueError, match="archived"):
        supersede_card(cfg, other["card_id"], new_content="Should fail.", apply=True)

    # 3. Cannot supersede by a non-memory (session) document.
    rw = connect_rw(cfg.db_path)
    try:
        upsert_document(
            rw,
            DocSpec(
                doc_id="session:claude:sess-nonmem",
                card_id="sess-nonmem",
                scope="session",
                origin="global",
                project_root="",
                repo_key="",
                source="claude",
                title="Session Doc",
                path="",
                tags=["claude"],
                source_session="claude:sess-nonmem",
                source_ref="",
                mtime=1.0,
                content_hash="abc",
                updated_at="2026-01-01T00:00:00Z",
                chunks=[ChunkSpec(0, 1, 1, "2026-01-01T00:00:00Z", "Session body", "h1")],
            ),
        )
        rw.commit()
    finally:
        rw.close()

    with pytest.raises(ValueError, match="non-memory"):
        supersede_card(cfg, active["card_id"], by_id="session:claude:sess-nonmem", apply=True)

    # 4. Out-of-vault old_path fails confinement BEFORE reading outside file or creating orphan card.
    outside_secret = tmp_path / "outside_secret.md"
    outside_secret.write_text("---\ntitle: Outside\n---\n\nTOP_SECRET_OUTSIDE_CONTENT\n", encoding="utf-8")
    before_files = set(cfg.memories_dir.glob("*.md"))
    conn = sqlite3.connect(str(cfg.db_path))
    try:
        conn.execute("UPDATE documents SET path = ? WHERE card_id = ?", (str(outside_secret), active["card_id"]))
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(OSError, match="escapes"):
        supersede_card(cfg, active["card_id"], new_content="Replacement body.", apply=False)
    with pytest.raises(OSError, match="escapes"):
        supersede_card(cfg, active["card_id"], new_content="Replacement body.", apply=True)
    # Zero orphan cards created on disk.
    assert set(cfg.memories_dir.glob("*.md")) == before_files


def test_verify_verdict_semantics_and_schema_v5_persistence(
    cfg: RotlessConfig,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import json
    import sqlite3

    from rotless.cli import main
    from rotless.store import SCHEMA_VERSION, get_efficacy_map, has_efficacy_table

    fixed_now = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
    card = add_card(cfg, "Use WAL mode for concurrent reads.", tags="sqlite", title="WAL mode rule")
    fpath = Path(card["path"])
    before_bytes = fpath.read_bytes()
    before_mtime = fpath.stat().st_mtime_ns

    # 1. no_effect and hurt update SQLite ONLY and leave Markdown completely untouched.
    res_ne = verify_card(cfg, card["card_id"], verdict="no_effect", now=fixed_now)
    assert res_ne["markdown_updated"] is False
    assert res_ne["verdict"] == "no_effect"
    assert res_ne["efficacy"]["no_effect"] == 1
    assert res_ne["efficacy"]["last_verdict"] == "no_effect"
    assert fpath.read_bytes() == before_bytes
    assert fpath.stat().st_mtime_ns == before_mtime

    res_hurt = verify_card(cfg, card["card_id"], verdict="hurt", now=fixed_now)
    assert res_hurt["markdown_updated"] is False
    assert res_hurt["efficacy"]["hurt"] == 1
    assert res_hurt["efficacy"]["no_effect"] == 1
    assert fpath.read_bytes() == before_bytes
    assert fpath.stat().st_mtime_ns == before_mtime

    # 2. Combining no_effect/hurt with stale flags fails fast with ValueError / CLI exit 2.
    for bad_verdict in ("no_effect", "hurt"):
        with pytest.raises(ValueError, match="Cannot combine"):
            verify_card(cfg, card["card_id"], verdict=bad_verdict, clear_stale=True, now=fixed_now)
        with pytest.raises(ValueError, match="Cannot combine"):
            verify_card(cfg, card["card_id"], verdict=bad_verdict, extend_days=30, now=fixed_now)
        with pytest.raises(ValueError, match="Cannot combine"):
            verify_card(cfg, card["card_id"], verdict=bad_verdict, stale_after="2027-01-01", now=fixed_now)

    rc_bad = main(["--home", str(cfg.data_dir), "verify", card["card_id"], "--verdict", "hurt", "--clear-stale"])
    assert rc_bad == 2
    capsys.readouterr()

    # 3. helped updates BOTH SQLite and Markdown verified_at, and CLI --json returns efficacy summary.
    rc_ok = main(["--home", str(cfg.data_dir), "verify", card["card_id"], "--verdict", "helped", "--json"])
    assert rc_ok == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["markdown_updated"] is True
    assert payload["verdict"] == "helped"
    assert payload["efficacy"]["helped"] == 1
    assert payload["efficacy"]["hurt"] == 1
    assert "verified_at:" in fpath.read_text(encoding="utf-8")

    # 4. card_efficacy survives sync --force (no ON DELETE CASCADE).
    run_sync(cfg, scope="memory", force=True)
    conn = connect_ro(cfg.db_path)
    assert conn is not None
    assert int(conn.execute("PRAGMA user_version").fetchone()[0]) == SCHEMA_VERSION == 5
    assert has_efficacy_table(conn) is True
    eff_map = get_efficacy_map(conn)
    conn.close()
    assert eff_map[card["card_id"]]["helped"] == 1
    assert eff_map[card["card_id"]]["hurt"] == 1
    assert eff_map[card["card_id"]]["no_effect"] == 1

    # 5. v4 DB backward compatibility on connect_ro (no card_efficacy table).
    v4_db = cfg.data_dir / "v4_legacy.sqlite"
    c4 = sqlite3.connect(str(v4_db))
    c4.execute("PRAGMA user_version = 4")
    c4.execute("CREATE TABLE sync_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    c4.commit()
    c4.close()
    ro4 = connect_ro(v4_db)
    assert ro4 is not None
    assert has_efficacy_table(ro4) is False
    assert get_efficacy_map(ro4) == {}
    ro4.close()
