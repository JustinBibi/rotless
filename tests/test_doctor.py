"""Tests for rotless doctor read-only diagnostics and conservative --fix [--apply]."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
from pathlib import Path

import pytest

import rotless.doctor as doctor_mod
import rotless.sync as sync_mod
from rotless.cli import main
from rotless.config import DEFAULT_CONFIG_TOML, RotlessConfig
from rotless.doctor import fix_doctor_issues, run_doctor
from rotless.store import (
    SCHEMA_VERSION,
    connect_ro,
    connect_rw,
    get_document_columns,
    get_review_decision,
    list_registered_projects,
    set_review_decision,
)
from rotless.sync import run_sync
from rotless.vault import add_card


def _make_healthy_home(cfg: RotlessConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    agent_home = tmp_path / "agent_home"
    agent_home.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(agent_home))
    cfg.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(cfg.data_dir, 0o700)
    cfg.memories_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(cfg.memories_dir, 0o700)
    cfg.config_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(cfg.config_path.parent, 0o700)
    cfg.config_path.write_text(DEFAULT_CONFIG_TOML, encoding="utf-8")
    os.chmod(cfg.config_path, 0o600)
    add_card(cfg, "Healthy baseline memory card.", tags="global")
    run_sync(cfg, scope="memory")
    return agent_home


def test_doctor_healthy_baseline_and_cli_flags(
    cfg: RotlessConfig,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    agent_home = _make_healthy_home(cfg, tmp_path, monkeypatch)
    rep = run_doctor(cfg, home=agent_home)
    assert rep["is_healthy"] is True
    assert rep["fail_count"] == 0
    assert rep["warn_count"] == 0

    # CLI --apply without --fix exits 2.
    assert main(["--home", str(cfg.data_dir), "doctor", "--apply"]) == 2
    capsys.readouterr()

    # CLI --json exits 0 on healthy vault.
    assert main(["--home", str(cfg.data_dir), "doctor", "--json"]) == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["is_healthy"] is True
    assert len(parsed["checks"]) == 9


def test_doctor_detects_and_fixes_fts5_corruption_dry_run_vs_apply(
    cfg: RotlessConfig,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    agent_home = _make_healthy_home(cfg, tmp_path, monkeypatch)

    # Inject an orphaned FTS5 row so chunks and chunks_fts diverge.
    conn = connect_rw(cfg.db_path)
    conn.execute("INSERT INTO chunks_fts(rowid, fts_text, tags, title) VALUES (999999, 'orphan', 'tag', 'title')")
    conn.commit()
    conn.close()

    rep = run_doctor(cfg, home=agent_home)
    by_id = {c["id"]: c for c in rep["checks"]}
    assert by_id["fts_consistency"]["status"] == "fail"
    assert by_id["fts_consistency"]["details"]["orphan_fts"] == 1
    assert rep["is_healthy"] is False

    # Dry-run --fix must NOT mutate the DB.
    dry = fix_doctor_issues(cfg, apply=False, home=agent_home)
    assert dry["applied"] is False
    assert dry["fix_count"] >= 1
    assert any(f["kind"] == "rebuild_fts_index" for f in dry["fixes"])
    assert run_doctor(cfg, home=agent_home)["fail_count"] == 1

    # --fix --apply rebuilds cleanly.
    applied = fix_doctor_issues(cfg, apply=True, home=agent_home)
    assert applied["applied"] is True
    assert applied["report"]["is_healthy"] is True
    assert applied["report"]["fail_count"] == 0


def test_doctor_rebuilds_corrupt_sqlite_and_preserves_trusted_projects(
    cfg: RotlessConfig,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    agent_home = _make_healthy_home(cfg, tmp_path, monkeypatch)

    # (a) Unreadable corrupt DB + WAL sidecar: renamed to .corrupt.* (0600), warning emitted, rebuilt cleanly.
    corrupt_payload = b"not a valid sqlite database payload"
    wal_payload = b"corrupt wal sidecar"
    wal_path = Path(f"{cfg.db_path}-wal")
    cfg.db_path.write_bytes(corrupt_payload)
    os.chmod(cfg.db_path, 0o600)
    wal_path.write_bytes(wal_payload)
    os.chmod(wal_path, 0o644)

    rep = run_doctor(cfg, home=agent_home)
    by_id = {c["id"]: c for c in rep["checks"]}
    assert by_id["sqlite_integrity"]["status"] == "fail"
    assert by_id["sqlite_integrity"]["details"]["corrupt"] is True

    dry = fix_doctor_issues(cfg, apply=False, home=agent_home)
    assert dry["applied"] is False
    assert dry["warnings"] == []
    assert cfg.db_path.read_bytes() == corrupt_payload

    # Track file_lock entries across doctor + sync to verify a single uninterrupted lock window.
    lock_acquisitions = 0
    orig_doctor_lock = doctor_mod.file_lock
    orig_sync_lock = sync_mod.file_lock

    from contextlib import contextmanager

    @contextmanager
    def _counting_doctor_lock(*args, **kwargs):
        nonlocal lock_acquisitions
        lock_acquisitions += 1
        with orig_doctor_lock(*args, **kwargs):
            yield

    @contextmanager
    def _counting_sync_lock(*args, **kwargs):
        nonlocal lock_acquisitions
        lock_acquisitions += 1
        with orig_sync_lock(*args, **kwargs):
            yield

    monkeypatch.setattr(doctor_mod, "file_lock", _counting_doctor_lock)
    monkeypatch.setattr(sync_mod, "file_lock", _counting_sync_lock)

    applied = fix_doctor_issues(cfg, apply=True, home=agent_home)
    assert lock_acquisitions == 1
    assert applied["applied"] is True
    assert applied["report"]["is_healthy"] is True
    rebuild_fixes = [f for f in applied["fixes"] if f["kind"] == "rebuild_corrupt_sqlite"]
    assert len(rebuild_fixes) == 1
    backup_path = Path(rebuild_fixes[0]["backup_path"])
    assert backup_path.name.startswith("index.sqlite.corrupt.")
    assert backup_path.read_bytes() == corrupt_payload
    assert stat.S_IMODE(backup_path.stat().st_mode) == 0o600
    wal_backup = Path(f"{backup_path}-wal")
    assert wal_backup.read_bytes() == wal_payload
    assert stat.S_IMODE(wal_backup.stat().st_mode) == 0o600
    assert applied["warnings"]
    assert str(backup_path) in applied["warnings"][0]
    assert "rotless trust" in applied["warnings"][0]

    # Verify baseline Markdown card was rebuilt into the fresh SQLite index.
    conn = connect_ro(cfg.db_path)
    assert conn is not None
    try:
        doc_count = int(conn.execute("SELECT COUNT(*) FROM documents WHERE scope = 'memory'").fetchone()[0])
    finally:
        conn.close()
    assert doc_count >= 1

    # (b) Readable state recovery: trusted project + review_state preserved across corrupt-DB rebuild.
    monkeypatch.setattr(doctor_mod, "file_lock", orig_doctor_lock)
    monkeypatch.setattr(sync_mod, "file_lock", orig_sync_lock)

    repo = tmp_path / "trusted-repo"
    (repo / ".git").mkdir(parents=True)
    local_card = add_card(cfg, "Trusted repo memory card.", tags="repo", local=True, cwd=repo)
    from rotless.store import get_efficacy_map, record_card_verdict, record_warmup_injections

    conn = connect_rw(cfg.db_path)
    try:
        set_review_decision(conn, "cand-hash-preserve", kind="memory", action="dismissed")
        record_card_verdict(conn, local_card["card_id"], "helped", "2026-12-10T10:00:00Z")
        conn.commit()
    finally:
        conn.close()
    assert record_warmup_injections(cfg.db_path, [local_card["card_id"]], "2026-12-10T11:00:00Z") is True

    # Simulate partial corruption (quick_check failure) while registered_projects, review_state, and card_efficacy remain readable.
    orig_integrity = doctor_mod._check_sqlite_integrity
    injected = False

    def _sim_corrupt_once(check_cfg: RotlessConfig) -> dict[str, object]:
        nonlocal injected
        if not injected:
            injected = True
            return {
                "id": "sqlite_integrity",
                "status": "fail",
                "summary": "SQLite PRAGMA quick_check failed: btree page corruption",
                "details": {"path": str(check_cfg.db_path), "corrupt": True, "quick_check": "btree page corruption"},
                "remediation": "Run 'rotless doctor --fix --apply' to rebuild the disposable index.",
            }
        return orig_integrity(check_cfg)

    monkeypatch.setattr(doctor_mod, "_check_sqlite_integrity", _sim_corrupt_once)
    rebuilt = fix_doctor_issues(cfg, apply=True, home=agent_home)
    assert injected is True
    assert rebuilt["applied"] is True
    assert rebuilt["report"]["is_healthy"] is True
    assert rebuilt["warnings"] == []
    rebuild2 = next(f for f in rebuilt["fixes"] if f["kind"] == "rebuild_corrupt_sqlite")
    backup_path2 = Path(rebuild2["backup_path"])
    assert backup_path2.is_file()
    assert backup_path2 != backup_path  # Unique suffix even when run within the same second.
    assert stat.S_IMODE(backup_path2.stat().st_mode) == 0o600

    # Trusted project, review_state, card_efficacy, and project memory doc must all be preserved.
    conn = connect_ro(cfg.db_path)
    assert conn is not None
    try:
        trusted_roots = [p["project_root"] for p in list_registered_projects(conn, trusted_only=True)]
        review_dec = get_review_decision(conn, "cand-hash-preserve")
        eff_map = get_efficacy_map(conn)
        proj_docs = int(
            conn.execute("SELECT COUNT(*) FROM documents WHERE origin = 'project'").fetchone()[0]
        )
    finally:
        conn.close()
    assert str(repo.resolve()) in trusted_roots
    assert review_dec is not None and review_dec["action"] == "dismissed"
    assert eff_map[local_card["card_id"]]["helped"] == 1
    assert eff_map[local_card["card_id"]]["injections"] == 1
    assert proj_docs >= 1


def test_doctor_fts5_shadow_table_error_falls_back_to_backup_rebuild(
    cfg: RotlessConfig,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    agent_home = _make_healthy_home(cfg, tmp_path, monkeypatch)

    # Inject orphaned FTS5 row so doctor detects fts_consistency failure.
    conn = connect_rw(cfg.db_path)
    try:
        conn.execute("INSERT INTO chunks_fts(rowid, fts_text, tags, title) VALUES (888888, 'orphan', 't', 'title')")
        conn.commit()
    finally:
        conn.close()

    # Simulate sqlite3.DatabaseError raised by DELETE FROM chunks_fts when shadow tables are corrupt.
    orig_connect_rw = doctor_mod.connect_rw

    class _CorruptFtsConn:
        def __init__(self, inner: sqlite3.Connection) -> None:
            self._inner = inner

        def execute(self, sql: str, *args, **kwargs):
            if "DELETE FROM chunks_fts" in sql:
                raise sqlite3.DatabaseError("database disk image is malformed")
            return self._inner.execute(sql, *args, **kwargs)

        def commit(self) -> None:
            self._inner.commit()

        def rollback(self) -> None:
            self._inner.rollback()

        def close(self) -> None:
            self._inner.close()

    def _wrapped_connect_rw(db_path: Path, *args, **kwargs):
        return _CorruptFtsConn(orig_connect_rw(db_path, *args, **kwargs))

    monkeypatch.setattr(doctor_mod, "connect_rw", _wrapped_connect_rw)

    applied = fix_doctor_issues(cfg, apply=True, home=agent_home)
    assert applied["applied"] is True
    assert applied["report"]["is_healthy"] is True
    fts_fix = next(f for f in applied["fixes"] if f["kind"] == "rebuild_fts_index")
    assert fts_fix["fallback"] == "rebuild_corrupt_sqlite"
    backup_path = Path(fts_fix["backup_path"])
    assert backup_path.is_file()
    assert stat.S_IMODE(backup_path.stat().st_mode) == 0o600
    assert applied["warnings"]  # No registered_projects or review_state existed, so warning is emitted.


def test_doctor_v2_to_v3_migration_avoids_session_rescan(
    cfg: RotlessConfig,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    agent_home = _make_healthy_home(cfg, tmp_path, monkeypatch)

    # Downgrade DB to simulate a v2 schema (user_version=2, no aliases column).
    conn = sqlite3.connect(str(cfg.db_path))
    try:
        conn.execute("ALTER TABLE documents DROP COLUMN aliases")
        conn.execute("PRAGMA user_version = 2")
        conn.execute(
            "INSERT INTO sync_meta(key, value) VALUES ('indexed_schema_version', '2') "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value"
        )
        conn.commit()
    finally:
        conn.close()

    rep = run_doctor(cfg, home=agent_home)
    by_id = {c["id"]: c for c in rep["checks"]}
    assert by_id["sqlite_integrity"]["status"] == "warn"
    assert by_id["sqlite_integrity"]["details"]["needs_migration"] is True
    assert by_id["fts_consistency"]["status"] == "pass"

    # Dry-run plans upgrade_schema_index (not rebuild_fts_index).
    dry = fix_doctor_issues(cfg, apply=False, home=agent_home)
    assert dry["applied"] is False
    assert dry["warnings"] == []
    assert [f["kind"] for f in dry["fixes"]] == ["upgrade_schema_index"]

    # Ensure collect_sessions is NOT invoked and run_sync is called with scope="memory", force=False, lock_held=True.
    def _forbid_sessions(*args, **kwargs):
        raise AssertionError("collect_sessions should not be called during schema-only upgrade")

    sync_calls: list[dict[str, object]] = []
    orig_run_sync = doctor_mod.run_sync

    def _spy_run_sync(sync_cfg: RotlessConfig, **kwargs):
        sync_calls.append(dict(kwargs))
        return orig_run_sync(sync_cfg, **kwargs)

    monkeypatch.setattr(sync_mod, "collect_sessions", _forbid_sessions)
    monkeypatch.setattr(doctor_mod, "run_sync", _spy_run_sync)

    applied = fix_doctor_issues(cfg, apply=True, home=agent_home)
    assert applied["applied"] is True
    assert applied["warnings"] == []
    assert applied["report"]["is_healthy"] is True
    assert applied["report"]["warn_count"] == 0
    assert sync_calls == [{"scope": "memory", "force": False, "lock_held": True}]

    conn = connect_ro(cfg.db_path)
    assert conn is not None
    try:
        assert int(conn.execute("PRAGMA user_version").fetchone()[0]) == SCHEMA_VERSION
        assert "aliases" in get_document_columns(conn)
    finally:
        conn.close()


def test_doctor_prunes_orphaned_projects_and_tightens_loose_permissions(
    cfg: RotlessConfig,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    agent_home = _make_healthy_home(cfg, tmp_path, monkeypatch)

    # Create a trusted repo, then delete it from disk to leave an orphan in registered_projects.
    orphan_repo = tmp_path / "deleted-repo"
    (orphan_repo / ".git").mkdir(parents=True)
    add_card(cfg, "Repo card.", tags="ci", local=True, cwd=orphan_repo)
    import shutil

    shutil.rmtree(orphan_repo)

    # Loosen permissions on data_dir and db_path.
    os.chmod(cfg.data_dir, 0o755)  # noqa: S103
    os.chmod(cfg.db_path, 0o644)

    rep = run_doctor(cfg, home=agent_home)
    by_id = {c["id"]: c for c in rep["checks"]}
    assert by_id["permissions"]["status"] == "warn"
    assert by_id["trusted_projects"]["status"] == "warn"
    assert str(orphan_repo.resolve()) in by_id["trusted_projects"]["details"]["orphaned"]

    dry = fix_doctor_issues(cfg, apply=False, home=agent_home)
    assert dry["applied"] is False
    assert stat.S_IMODE(cfg.db_path.stat().st_mode) == 0o644

    applied = fix_doctor_issues(cfg, apply=True, home=agent_home)
    assert applied["applied"] is True
    assert stat.S_IMODE(cfg.data_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(cfg.db_path.stat().st_mode) == 0o600
    after_by_id = {c["id"]: c for c in applied["report"]["checks"]}
    assert after_by_id["permissions"]["status"] == "pass"
    assert after_by_id["trusted_projects"]["status"] == "pass"


def test_doctor_agent_integrations_never_mutated_by_fix(
    cfg: RotlessConfig,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    agent_home = _make_healthy_home(cfg, tmp_path, monkeypatch)

    # Broken hook binary path in Claude settings.json + outdated Codex SKILL.md.
    claude_dir = agent_home / ".claude"
    claude_dir.mkdir(parents=True)
    settings_file = claude_dir / "settings.json"
    orig_settings = json.dumps(
        {
            "hooks": {
                "SessionStart": [
                    {"hooks": [{"type": "command", "command": "/nonexistent/bin/rotless warmup --format claude-hook"}]}
                ]
            }
        }
    )
    settings_file.write_text(orig_settings, encoding="utf-8")

    codex_skill = agent_home / ".codex" / "skills" / "rotless" / "SKILL.md"
    codex_skill.parent.mkdir(parents=True)
    codex_skill.write_text("outdated skill content", encoding="utf-8")

    rep = run_doctor(cfg, home=agent_home)
    by_id = {c["id"]: c for c in rep["checks"]}
    assert by_id["agent_integrations"]["status"] == "fail"
    assert "rotless init -y" in by_id["agent_integrations"]["remediation"]

    # Running --fix --apply must NEVER modify external agent hook or skill files.
    applied = fix_doctor_issues(cfg, apply=True, home=agent_home)
    assert settings_file.read_text(encoding="utf-8") == orig_settings
    assert codex_skill.read_text(encoding="utf-8") == "outdated skill content"
    after_by_id = {c["id"]: c for c in applied["report"]["checks"]}
    assert after_by_id["agent_integrations"]["status"] == "fail"

    # Symlinked DB fails and is never followed or unlinked by --fix.
    real_outside = tmp_path / "outside.sqlite"
    real_outside.write_bytes(b"keep-me")
    cfg.db_path.unlink()
    cfg.db_path.symlink_to(real_outside)
    sym_rep = run_doctor(cfg, home=agent_home)
    sym_by_id = {c["id"]: c for c in sym_rep["checks"]}
    assert sym_by_id["permissions"]["status"] == "fail"
    assert sym_by_id["sqlite_integrity"]["status"] == "fail"
    fix_doctor_issues(cfg, apply=True, home=agent_home)
    assert cfg.db_path.is_symlink()
    assert real_outside.read_bytes() == b"keep-me"


def test_doctor_validates_on_demand_rerank_in_fts_and_hybrid_modes(
    rotless_home: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from rotless.config import load_config

    agent_home = tmp_path / "agent_home"
    agent_home.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(agent_home))
    cfg_path = rotless_home / "config.toml"

    # 1. FTS mode with on-demand rerank (enabled=false, base_url set), missing model + unset api_key_env -> warn.
    monkeypatch.delenv("DOC_RERANK_KEY", raising=False)
    cfg_path.write_text(
        """
config_version = 1

[retrieval]
mode = "fts"

[retrieval.rerank]
enabled = false
base_url = "https://api.jina.ai/v1/rerank"
model = ""
api_key_env = "DOC_RERANK_KEY"
""",
        encoding="utf-8",
    )
    os.chmod(cfg_path, 0o600)
    rep_warn = run_doctor(load_config(rotless_home, quiet=True), home=agent_home)
    ret_warn = next(c for c in rep_warn["checks"] if c["id"] == "retrieval")
    assert ret_warn["status"] == "warn"
    assert "model is empty" in ret_warn["summary"]
    assert "DOC_RERANK_KEY" in ret_warn["summary"]

    # 2. FTS mode with valid on-demand rerank -> pass with on-demand note.
    monkeypatch.setenv("DOC_RERANK_KEY", "secret-rk")
    cfg_path.write_text(
        """
config_version = 1

[retrieval]
mode = "fts"

[retrieval.rerank]
enabled = false
base_url = "https://api.jina.ai/v1/rerank"
model = "jina-reranker-v2"
api_key_env = "DOC_RERANK_KEY"
""",
        encoding="utf-8",
    )
    os.chmod(cfg_path, 0o600)
    rep_ok = run_doctor(load_config(rotless_home, quiet=True), home=agent_home)
    ret_ok = next(c for c in rep_ok["checks"] if c["id"] == "retrieval")
    assert ret_ok["status"] == "pass"
    assert "on-demand rerank configured" in ret_ok["summary"]
    assert ret_ok["details"]["rerank_configured"] is True

    # 3. Hybrid mode with on-demand rerank (enabled=false, invalid scheme) -> warn.
    cfg_path.write_text(
        """
config_version = 1

[retrieval]
mode = "hybrid"

[retrieval.embedding]
base_url = "http://127.0.0.1:11434/v1"
model = "nomic-embed-text"

[retrieval.rerank]
enabled = false
base_url = "ftp://bad.example/rerank"
model = "mock-rk"
""",
        encoding="utf-8",
    )
    os.chmod(cfg_path, 0o600)
    rep_hyb = run_doctor(load_config(rotless_home, quiet=True), home=agent_home)
    ret_hyb = next(c for c in rep_hyb["checks"] if c["id"] == "retrieval")
    assert ret_hyb["status"] == "warn"
    assert "Invalid [retrieval.rerank].base_url" in ret_hyb["summary"]


def test_doctor_custom_memories_dir_permissions_and_symlink(
    rotless_home: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from rotless.config import load_config

    agent_home = tmp_path / "agent_home"
    agent_home.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(agent_home))
    cfg_path = rotless_home / "config.toml"

    # 1. Custom memories_dir with 0755 passes cleanly.
    custom_dir = tmp_path / "syncthing-memories"
    custom_dir.mkdir(mode=0o755)
    os.chmod(custom_dir, 0o755)  # noqa: S103
    cfg_path.write_text(
        f'config_version = 1\n\n[storage]\nmemories_dir = "{custom_dir}"\n',
        encoding="utf-8",
    )
    os.chmod(cfg_path, 0o600)
    cfg_custom = load_config(rotless_home, quiet=True)
    add_card(cfg_custom, "Synced vault card.", tags="global")
    rep_ok = run_doctor(cfg_custom, home=agent_home)
    perm_ok = next(c for c in rep_ok["checks"] if c["id"] == "permissions")
    assert perm_ok["status"] == "pass"

    # 2. Custom memories_dir with g+w / o+w (0775) warns and --fix --apply strips 0o022 -> 0755.
    os.chmod(custom_dir, 0o775)  # noqa: S103
    rep_loose = run_doctor(cfg_custom, home=agent_home)
    perm_loose = next(c for c in rep_loose["checks"] if c["id"] == "permissions")
    assert perm_loose["status"] == "warn"
    assert perm_loose["details"]["loose"][0]["name"] == "memories_dir"
    assert perm_loose["details"]["loose"][0]["expected"] == "0o755"

    fixed = fix_doctor_issues(cfg_custom, apply=True, home=agent_home)
    assert fixed["applied"] is True
    assert stat.S_IMODE(custom_dir.stat().st_mode) == 0o755
    perm_after = next(c for c in fixed["report"]["checks"] if c["id"] == "permissions")
    assert perm_after["status"] == "pass"

    # 3. Symlinked custom memories_dir fails permissions check.
    sym_dir = tmp_path / "sym-memories"
    sym_dir.symlink_to(custom_dir)
    cfg_path.write_text(
        f'config_version = 1\n\n[storage]\nmemories_dir = "{sym_dir}"\n',
        encoding="utf-8",
    )
    os.chmod(cfg_path, 0o600)
    rep_sym = run_doctor(load_config(rotless_home, quiet=True), home=agent_home)
    perm_sym = next(c for c in rep_sym["checks"] if c["id"] == "permissions")
    assert perm_sym["status"] == "fail"
    assert any(s["name"] == "memories_dir" for s in perm_sym["details"]["symlinks"])

    # 4. Relative memories_dir emits config warning.
    cfg_path.write_text('config_version = 1\n\n[storage]\nmemories_dir = "rel/path"\n', encoding="utf-8")
    os.chmod(cfg_path, 0o600)
    rep_rel = run_doctor(load_config(rotless_home, quiet=True), home=agent_home)
    cfg_rel_chk = next(c for c in rep_rel["checks"] if c["id"] == "config")
    assert cfg_rel_chk["status"] == "warn"
    assert "absolute path" in cfg_rel_chk["summary"]

    # 5. Non-directory regular file configured as memories_dir fails permissions check.
    not_a_dir = tmp_path / "regular-file-vault"
    not_a_dir.write_text("oops", encoding="utf-8")
    os.chmod(not_a_dir, 0o644)
    cfg_path.write_text(f'config_version = 1\n\n[storage]\nmemories_dir = "{not_a_dir}"\n', encoding="utf-8")
    os.chmod(cfg_path, 0o600)
    rep_file = run_doctor(load_config(rotless_home, quiet=True), home=agent_home)
    perm_file = next(c for c in rep_file["checks"] if c["id"] == "permissions")
    assert perm_file["status"] == "fail"
    assert rep_file["is_healthy"] is False
    assert any(n["name"] == "memories_dir" for n in perm_file["details"]["not_dirs"])

    # 6. Special mode bits (e.g. setgid 0o2755) on custom memories_dir warn and fix strips to 0o755.
    special_dir = tmp_path / "special-bit-memories"
    special_dir.mkdir(mode=0o755)
    os.chmod(special_dir, 0o2755)  # noqa: S103
    if stat.S_IMODE(special_dir.stat().st_mode) & 0o7000:
        cfg_path.write_text(f'config_version = 1\n\n[storage]\nmemories_dir = "{special_dir}"\n', encoding="utf-8")
        os.chmod(cfg_path, 0o600)
        cfg_sp = load_config(rotless_home, quiet=True)
        rep_sp = run_doctor(cfg_sp, home=agent_home)
        perm_sp = next(c for c in rep_sp["checks"] if c["id"] == "permissions")
        assert perm_sp["status"] == "warn"
        assert perm_sp["details"]["loose"][0]["expected"] == "0o755"
        fix_doctor_issues(cfg_sp, apply=True, home=agent_home)
        assert stat.S_IMODE(special_dir.stat().st_mode) == 0o755


def test_doctor_sidecar_symlinks_block_rebuild_and_partial_restore_isolation(
    cfg: RotlessConfig,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from rotless.store import get_efficacy_map

    agent_home = _make_healthy_home(cfg, tmp_path, monkeypatch)

    # 1. Symlinked -wal sidecar sets symlink=True so doctor --fix refuses rebuild.
    outside_wal = tmp_path / "outside_sidecar.wal"
    outside_wal.write_bytes(b"preserve-me")
    wal_path = Path(f"{cfg.db_path}-wal")
    if wal_path.exists() or wal_path.is_symlink():
        wal_path.unlink()
    wal_path.symlink_to(outside_wal)
    try:
        rep = run_doctor(cfg, home=agent_home)
        sq = next(c for c in rep["checks"] if c["id"] == "sqlite_integrity")
        assert sq["status"] == "fail"
        assert sq["details"]["symlink"] is True
        applied = fix_doctor_issues(cfg, apply=True, home=agent_home)
        assert not any(f["kind"] == "rebuild_corrupt_sqlite" for f in applied["fixes"])
        assert wal_path.is_symlink()
        assert outside_wal.read_bytes() == b"preserve-me"
    finally:
        wal_path.unlink()

    # 2. Malformed row in card_efficacy does NOT abort restoring valid rows across tables.
    fresh_db = tmp_path / "restore_isolation.sqlite"
    doctor_mod._restore_preserved_state(
        fresh_db,
        projects=[
            {
                "project_root": str(tmp_path / "good-repo"),
                "repo_key": "rk1",
                "repo_name": "good-repo",
                "trusted_at": "2026-12-01T00:00:00Z",
                "last_seen_at": "2026-12-01T00:00:00Z",
            },
            {"missing_required_keys": True},
        ],
        reviews=[
            {
                "candidate_hash": "h-good",
                "kind": "memory",
                "action": "dismissed",
                "decided_at": "2026-12-01T00:00:00Z",
            },
            {"candidate_hash": "h-bad"},
        ],
        efficacy=[
            {"card_id": "bad-int-row", "injections": "not-an-integer"},
            {"card_id": "good-eff-row", "injections": 7, "helped": 2, "hurt": 1},
        ],
    )
    ro = connect_ro(fresh_db)
    assert ro is not None
    try:
        assert len(list_registered_projects(ro, trusted_only=True)) == 1
        assert get_review_decision(ro, "h-good") is not None
        eff = get_efficacy_map(ro)
        assert eff["good-eff-row"]["injections"] == 7
        assert eff["good-eff-row"]["helped"] == 2
        assert "bad-int-row" not in eff
    finally:
        ro.close()

    # 3. _prepare_corrupt_db_rebuild warns when projects is empty even if card_efficacy had rows.
    warn_db = tmp_path / "warn_no_projects.sqlite"
    rw = connect_rw(warn_db)
    try:
        rw.execute("INSERT INTO card_efficacy(card_id, injections) VALUES ('c1', 3)")
        rw.commit()
    finally:
        rw.close()
    warns: list[str] = []
    doctor_mod._prepare_corrupt_db_rebuild(warn_db, warns)
    assert len(warns) == 1
    assert "recovered 0 registered_projects" in warns[0]
    assert "rotless trust" in warns[0]
