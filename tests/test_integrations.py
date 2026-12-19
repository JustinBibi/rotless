"""Tests for Tier 1 agent integrations: idempotent init, 0600 backups, JSONC fallback, uninstall, Day-0."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

from rotless.config import RotlessConfig
from rotless.integrations import run_init
from rotless.integrations.base import load_template


def test_init_idempotent_backup_and_uninstall(
    cfg: RotlessConfig,
    fake_agent_home: Path,
    fake_git_repo: Path,
    capsys,
) -> None:
    # Seed pre-existing Claude settings with env secret and Codex/Antigravity/Cursor dirs.
    claude_settings = fake_agent_home / ".claude" / "settings.json"
    claude_settings.write_text(json.dumps({"env": {"MY_TOKEN": "keep-safe"}, "hooks": {}}), encoding="utf-8")
    (fake_agent_home / ".gemini" / "config").mkdir(parents=True)
    (fake_agent_home / ".gemini" / "config" / "hooks.json").write_text("{}", encoding="utf-8")
    (fake_git_repo / ".cursor").mkdir()

    # Dry-run writes nothing.
    assert run_init(cfg, dry_run=True, home=fake_agent_home, cwd=fake_git_repo) == 0
    capsys.readouterr()
    assert not cfg.config_path.exists()

    # Apply install + Day-0 scan.
    assert run_init(cfg, yes=True, bin_path="/usr/local/bin/rotless", home=fake_agent_home, cwd=fake_git_repo) == 0
    out = capsys.readouterr().out
    assert "Detected local sessions" in out
    assert "rotless review" in out

    # Verify hooks installed & 0600 backup created.
    claude_data = json.loads(claude_settings.read_text(encoding="utf-8"))
    assert len(claude_data["hooks"]["SessionStart"]) == 1
    assert "$PWD" not in claude_data["hooks"]["SessionStart"][0]["hooks"][0]["command"]
    bak = fake_agent_home / ".claude" / "settings.json.rotless.bak"
    assert bak.is_file()
    if os.name == "posix":
        assert stat.S_IMODE(bak.stat().st_mode) == 0o600

    # Idempotent second run changes nothing.
    assert run_init(cfg, yes=True, no_scan=True, as_json=True, home=fake_agent_home, cwd=fake_git_repo) == 0
    second = json.loads(capsys.readouterr().out)
    assert second["modified"] == []

    # Cursor rule installed.
    assert (fake_git_repo / ".cursor" / "rules" / "rotless.mdc").is_file()

    # Uninstall cleanly restores/removes hooks and preserves pre-existing keys.
    assert run_init(cfg, uninstall=True, yes=True, home=fake_agent_home, cwd=fake_git_repo) == 0
    capsys.readouterr()
    after_claude = json.loads(claude_settings.read_text(encoding="utf-8"))
    assert after_claude["env"]["MY_TOKEN"] == "keep-safe"
    assert "SessionStart" not in after_claude["hooks"]
    assert not (fake_git_repo / ".cursor" / "rules" / "rotless.mdc").exists()


def test_jsonc_comments_trigger_manual_required_without_overwrite(
    cfg: RotlessConfig,
    tmp_path: Path,
    capsys,
) -> None:
    home = tmp_path / "jsonc_home"
    claude_dir = home / ".claude"
    claude_dir.mkdir(parents=True)
    jsonc_content = '// user comment must not be destroyed\n{"hooks": {}}\n'
    settings = claude_dir / "settings.json"
    settings.write_text(jsonc_content, encoding="utf-8")

    assert run_init(cfg, agents=["claude"], yes=True, no_scan=True, as_json=True, home=home) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["plans"][0]["status"] == "manual_required"
    assert settings.read_text(encoding="utf-8") == jsonc_content


def test_init_updates_outdated_skill_and_cursor_templates_without_rewriting_hooks(
    cfg: RotlessConfig,
    fake_agent_home: Path,
    fake_git_repo: Path,
    capsys,
) -> None:
    claude_settings = fake_agent_home / ".claude" / "settings.json"
    claude_settings.write_text("{}", encoding="utf-8")
    (fake_agent_home / ".codex").mkdir(parents=True, exist_ok=True)
    (fake_agent_home / ".gemini" / "config").mkdir(parents=True, exist_ok=True)
    (fake_agent_home / ".gemini" / "config" / "hooks.json").write_text("{}", encoding="utf-8")
    (fake_git_repo / ".cursor").mkdir(exist_ok=True)

    assert run_init(cfg, yes=True, no_scan=True, home=fake_agent_home, cwd=fake_git_repo) == 0
    capsys.readouterr()

    skill_paths = [
        fake_agent_home / ".claude" / "skills" / "rotless" / "SKILL.md",
        fake_agent_home / ".codex" / "skills" / "rotless" / "SKILL.md",
        fake_agent_home / ".gemini" / "config" / "skills" / "rotless" / "SKILL.md",
    ]
    cursor_rule = fake_git_repo / ".cursor" / "rules" / "rotless.mdc"
    for sp in skill_paths:
        sp.write_text("old v0.2 skill", encoding="utf-8")
    cursor_rule.write_text("old v0.2 cursor rule", encoding="utf-8")

    # Dry-run reports 'ready' targeting only the 4 outdated templates and prints 'Update ...'.
    assert run_init(cfg, dry_run=True, no_scan=True, home=fake_agent_home, cwd=fake_git_repo) == 0
    dry_text = capsys.readouterr().out
    assert "Update rotless SKILL.md" in dry_text
    assert "Update Cursor project rule" in dry_text

    assert run_init(cfg, dry_run=True, no_scan=True, as_json=True, home=fake_agent_home, cwd=fake_git_repo) == 0
    dry_report = json.loads(capsys.readouterr().out)
    assert all(p["status"] == "ready" for p in dry_report["plans"])
    planned_files = {f for p in dry_report["plans"] for f in p["files"]}
    assert planned_files == {*(str(p) for p in skill_paths), str(cursor_rule)}
    assert cursor_rule.read_text(encoding="utf-8") == "old v0.2 cursor rule"

    # Applying init refreshes all 4 templates without rewriting existing hook config files or creating extra backups.
    assert run_init(cfg, yes=True, no_scan=True, as_json=True, home=fake_agent_home, cwd=fake_git_repo) == 0
    applied = json.loads(capsys.readouterr().out)
    modified_set = set(applied["modified"])
    assert {str(p) for p in skill_paths}.issubset(modified_set)
    assert str(cursor_rule) in modified_set
    assert str(claude_settings) not in modified_set
    assert str(fake_agent_home / ".codex" / "hooks.json") not in modified_set
    assert str(fake_agent_home / ".gemini" / "config" / "hooks.json") not in modified_set
    assert not (fake_agent_home / ".claude" / "settings.json.rotless.1.bak").exists()

    expected_skill = load_template("SKILL.md")
    assert "Cue – Lesson – Evidence" in expected_skill
    assert "## Cue" in expected_skill and "## Lesson" in expected_skill and "## Evidence" in expected_skill
    assert "similar_cards" in expected_skill
    assert "Single-Turn Batch Closure" in expected_skill
    assert "2-strike recall rule" in expected_skill
    assert "3-question admission gate" in expected_skill
    for sp in skill_paths:
        assert sp.read_text(encoding="utf-8") == expected_skill
    expected_cursor = load_template("cursor_rule.mdc")
    assert "Cue – Lesson – Evidence" in expected_cursor
    assert "similar_cards" in expected_cursor
    assert "2 consecutive failures" in expected_cursor
    assert cursor_rule.read_text(encoding="utf-8") == expected_cursor

    # Subsequent init is a clean no-op again.
    assert run_init(cfg, yes=True, no_scan=True, as_json=True, home=fake_agent_home, cwd=fake_git_repo) == 0
    third = json.loads(capsys.readouterr().out)
    assert third["modified"] == []
