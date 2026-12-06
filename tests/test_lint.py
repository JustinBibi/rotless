"""Tests for anti-rot linter: staleness, broken supersede, invisible Unicode, permissions, and CI exit codes."""

from __future__ import annotations

import os
from pathlib import Path

from rotless.config import RotlessConfig
from rotless.lint import run_lint
from rotless.vault import add_card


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
