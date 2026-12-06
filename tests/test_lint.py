"""Tests for anti-rot linter: staleness, broken supersede, invisible Unicode, permissions, and CI exit codes."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from rotless.config import RotlessConfig
from rotless.lint import fix_lint_issues, run_lint
from rotless.sync import run_sync
from rotless.vault import add_card, supersede_card


def test_lint_flags_stale_broken_unicode_and_permissions(
    cfg: RotlessConfig,
    fake_git_repo: Path,
) -> None:
    add_card(cfg, "Clean verified rule.", tags="global", verified=True)
    assert run_lint(cfg)["is_healthy"]

    # Create a card with expired stale_after and broken superseded_by.
    add_card(
        cfg,
        "Expired framework workaround.",
        tags="temp",
        stale_after="2020-01-01",
    )
    bad_local = add_card(cfg, "Local note.", tags="ci", local=True, cwd=fake_git_repo)
    bad_path = Path(bad_local["path"])
    # Inject invisible BiDi char + broken superseded_by directly on disk.
    raw = bad_path.read_text(encoding="utf-8")
    raw = raw.replace('status: "stable"', 'status: "stable"\nsuperseded_by: "missing-id"')
    bad_path.write_text(raw + "\nHidden\u202econtent\n", encoding="utf-8")

    # Local lint detects broken supersede, status mismatch, and invisible Unicode.
    local_report = run_lint(cfg, local_only=True, cwd=fake_git_repo)
    assert not local_report["is_healthy"]
    assert len(local_report["broken_supersedes"]) == 1
    assert len(local_report["status_mismatches"]) == 1
    assert len(local_report["invisible_unicode"]) == 1

    # Global lint detects stale note & overly permissive db file mode.
    os.chmod(cfg.db_path, 0o644)
    global_report = run_lint(cfg)
    assert not global_report["is_healthy"]
    assert len(global_report["stale_notes"]) >= 1
    assert len(global_report["insecure_permissions"]) >= 1


def test_lint_fix_dry_run_and_apply(cfg: RotlessConfig, fake_git_repo: Path) -> None:
    rep = add_card(cfg, "New rule.", tags="ci", local=True, cwd=fake_git_repo, title="Replacement rule")
    target = add_card(cfg, "Old rule.", tags="ci", local=True, cwd=fake_git_repo, title="Outdated rule")
    tpath = Path(target["path"])
    raw = tpath.read_text(encoding="utf-8")
    # Inject valid-target status_mismatch and invisible BiDi character.
    raw = raw.replace('status: "stable"', f'status: "stable"\nsuperseded_by: "{rep["card_id"]}"')
    tpath.write_text(raw + "\nHidden\u202enote\n", encoding="utf-8")

    # Add a stale note that requires manual intervention (not auto-fixed).
    add_card(cfg, "Stale note.", tags="temp", stale_after="2020-01-01")
    run_sync(cfg, scope="memory")
    os.chmod(cfg.db_path, 0o644)

    dry = fix_lint_issues(cfg, apply=False)
    assert not dry["applied"]
    assert dry["fix_count"] >= 2
    assert "\u202e" in tpath.read_text(encoding="utf-8")
    assert stat.S_IMODE(cfg.db_path.stat().st_mode) == 0o644

    applied = fix_lint_issues(cfg, apply=True)
    assert applied["applied"]
    assert stat.S_IMODE(cfg.db_path.stat().st_mode) == 0o600
    fixed_text = tpath.read_text(encoding="utf-8")
    assert "\u202e" not in fixed_text
    assert 'status: "superseded"' in fixed_text
    # Stale note remains unhealthy so CI exit code stays 1.
    assert not applied["report"]["is_healthy"]
    assert len(applied["report"]["stale_notes"]) == 1
    assert applied["report"]["invisible_unicode"] == []
    assert applied["report"]["status_mismatches"] == []
    assert applied["report"]["insecure_permissions"] == []


def test_lint_ignores_staleness_on_superseded_verified_card(cfg: RotlessConfig) -> None:
    import time

    old = add_card(cfg, "Legacy verified card.", tags="sqlite", verified=True, stale_after="2099-01-01")
    time.sleep(1.1)
    sup = supersede_card(cfg, old["card_id"], new_content="Modern verified card.", apply=True)
    assert sup["applied"]
    report = run_lint(cfg)
    assert report["stale_verifications"] == []
    assert report["stale_notes"] == []
    assert report["is_healthy"]
