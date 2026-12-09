"""Tests for anti-rot linter: staleness, broken supersede, invisible Unicode, permissions, and CI exit codes."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from rotless.cli import main
from rotless.config import RotlessConfig
from rotless.lint import fix_lint_issues, format_lint_github, run_lint
from rotless.sync import run_sync
from rotless.vault import add_card, archive_card, supersede_card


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


def test_lint_secret_and_workstation_path_audit_never_auto_fixed(
    cfg: RotlessConfig,
    fake_git_repo: Path,
) -> None:
    # Global card with workstation path is allowed; global card with secret is flagged.
    add_card(cfg, "Personal script at /Users/alice/bin/run.sh", tags="global", title="Personal path note")
    glob_secret = add_card(cfg, "Clean global text", tags="global", title="Secret note")
    gpath = Path(glob_secret["path"])
    gpath.write_text(
        gpath.read_text(encoding="utf-8").replace("Clean global text", "Token sk-proj-abcdefghijklmnop12345"),
        encoding="utf-8",
    )

    # Project card edited directly on disk with workstation path.
    proj = add_card(cfg, "Safe project note", tags="ci", local=True, cwd=fake_git_repo, title="CI deployment rule")
    ppath = Path(proj["path"])
    ppath.write_text(
        ppath.read_text(encoding="utf-8").replace("Safe project note", "Load /Users/dev/secret.env"),
        encoding="utf-8",
    )

    local_rep = run_lint(cfg, local_only=True, cwd=fake_git_repo)
    assert not local_rep["is_healthy"]
    assert len(local_rep["workstation_paths"]) == 1
    assert local_rep["leaked_secrets"] == []

    run_sync(cfg, scope="memory")
    global_rep = run_lint(cfg, cwd=fake_git_repo)
    assert not global_rep["is_healthy"]
    assert len(global_rep["leaked_secrets"]) == 1
    assert len(global_rep["workstation_paths"]) == 1

    # fix_lint_issues must NOT auto-redact leaked_secrets or workstation_paths.
    fixed = fix_lint_issues(cfg, apply=True, cwd=fake_git_repo)
    assert not fixed["report"]["is_healthy"]
    assert "leaked_secrets" in fixed["remaining_manual"]
    assert "workstation_paths" in fixed["remaining_manual"]
    assert "sk-proj-abcdefghijklmnop12345" in gpath.read_text(encoding="utf-8")


def test_lint_code_anchors_pinned_warning_and_github_format(
    cfg: RotlessConfig,
    fake_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
) -> None:
    src_dir = fake_git_repo / "src"
    src_dir.mkdir(parents=True)
    (src_dir / "worker.py").write_text(
        "class Worker:\n    def run(self):\n        return True\n",
        encoding="utf-8",
    )
    (src_dir / "helper.ts").write_text("export function buildKey() { return 'k'; }\n", encoding="utf-8")

    # Valid anchors pass cleanly.
    add_card(
        cfg,
        "Valid anchored card",
        tags="core",
        anchors="src/worker.py::Worker.run,src/helper.ts::buildKey",
        local=True,
        cwd=fake_git_repo,
    )
    # Broken symbol + missing file fail lint.
    add_card(
        cfg,
        "Broken anchored card",
        tags="core",
        anchors="src/worker.py::MissingFn,src/deleted.py",
        local=True,
        cwd=fake_git_repo,
        title="Broken anchor card",
    )
    # Archived card with broken anchor should be skipped.
    arch_card = add_card(
        cfg,
        "Deprecated migration note",
        tags="core",
        anchors="src/ghost.py",
        local=True,
        cwd=fake_git_repo,
        title="Legacy migration setup",
    )
    archive_card(cfg, arch_card["card_id"])

    # Create 6 pinned cards (> default limit 5) to trigger non-blocking pinned_warnings.
    for idx in range(6):
        add_card(
            cfg,
            f"Critical rule number {idx}",
            tags="core",
            title=f"Pinned rule {idx}",
            priority="pinned",
            local=True,
            cwd=fake_git_repo,
            force=True,
        )

    rep = run_lint(cfg, local_only=True, cwd=fake_git_repo)
    assert not rep["is_healthy"]
    assert len(rep["drifted_anchors"]) == 2
    assert len(rep["pinned_warnings"]) == 1
    assert rep["pinned_warnings"][0]["count"] == 6

    gh_out = format_lint_github(rep, cwd=fake_git_repo)
    assert "::error file=.rotless/memories/" in gh_out
    assert "title=rotless:drifted_anchors" in gh_out
    assert "::warning title=rotless:pinned_warnings" in gh_out

    monkeypatch.chdir(fake_git_repo)
    rc = main(["--home", str(cfg.data_dir), "lint", "--local", "--format", "github"])
    assert rc == 1
    captured = capsys.readouterr().out
    assert "::error" in captured
    assert "::warning" in captured


def test_lint_github_syntax_redaction_pinned_buckets_and_symlink_parent(
    cfg: RotlessConfig,
    fake_git_repo: Path,
    tmp_path: Path,
) -> None:
    # 1.format_lint_github must emit valid '::error title=...' (never '::errortitle='), escape ','/':' in file=, and redact secrets.
    synth_report = {
        "stale_notes": [{"doc_id": "d1", "title": "Expired Card", "stale_after": "2020-01-01", "path": ""}],
        "leaked_secrets": [
            {
                "doc_id": "d2",
                "title": "Key sk-proj-abcdefghijklmnop12345",
                "path": str(fake_git_repo / ".rotless" / "memories" / "a,b:c.md"),
            }
        ],
        "duplicate_candidates": [],
        "pinned_warnings": [],
    }
    gh = format_lint_github(synth_report, cwd=fake_git_repo)
    assert "::errortitle=" not in gh
    assert "::error title=rotless:stale_notes::" in gh
    assert "file=.rotless/memories/a%2Cb%3Ac.md,title=rotless:leaked_secrets::" in gh
    assert "sk-proj-abcdefghijklmnop12345" not in gh

    # 2. Global pinned cards for different project:<repo> tags must bucket separately (no false global warning).
    for repo_idx in range(3):
        for card_idx in range(2):
            add_card(
                cfg,
                f"Scoped rule {repo_idx}-{card_idx}",
                tags=f"project:repo-{repo_idx}",
                title=f"Scoped {repo_idx}-{card_idx}",
                priority="pinned",
                force=True,
            )
    rep_buckets = run_lint(cfg)
    assert rep_buckets["pinned_warnings"] == []

    # 3. Symlinked .rotless parent directory must not leak outside files in run_lint --local.
    outside_dir = tmp_path / "outside-rotless"
    (outside_dir / "memories").mkdir(parents=True)
    (outside_dir / "memories" / "leak.md").write_text(
        '---\nid: "leak-1"\ntitle: "Outside"\ntags: ["x"]\n---\n\nToken sk-proj-abcdefghijklmnop12345\n',
        encoding="utf-8",
    )
    sym_repo = tmp_path / "sym-repo"
    (sym_repo / ".git").mkdir(parents=True)
    (sym_repo / ".rotless").symlink_to(outside_dir)
    sym_rep = run_lint(cfg, local_only=True, cwd=sym_repo)
    assert sym_rep["total_memories"] == 0
    assert sym_rep["leaked_secrets"] == []


def test_lint_detects_secret_and_workstation_path_in_aliases(
    cfg: RotlessConfig,
    fake_git_repo: Path,
) -> None:
    proj_card = add_card(
        cfg,
        "Clean project body.",
        title="Alias security card",
        aliases="safe-alias",
        local=True,
        cwd=fake_git_repo,
    )
    cpath = Path(proj_card["path"])
    cpath.write_text(
        cpath.read_text(encoding="utf-8").replace(
            'aliases: ["safe-alias"]',
            'aliases: ["sk-proj-abcdefghijklmnop12345", "/Users/alice/secret"]',
        ),
        encoding="utf-8",
    )
    report = run_lint(cfg, local_only=True, cwd=fake_git_repo)
    assert not report["is_healthy"]
    assert len(report["leaked_secrets"]) == 1
    assert len(report["workstation_paths"]) == 1
