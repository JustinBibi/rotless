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


def test_lint_custom_memories_dir_permissions_and_symlink(
    rotless_home: Path,
    tmp_path: Path,
) -> None:
    from rotless.config import load_config

    cfg_path = rotless_home / "config.toml"
    custom_dir = tmp_path / "custom-vault"
    custom_dir.mkdir(mode=0o755)
    os.chmod(custom_dir, 0o755)  # noqa: S103
    cfg_path.write_text(f'[storage]\nmemories_dir = "{custom_dir}"\n', encoding="utf-8")
    os.chmod(cfg_path, 0o600)

    cfg_custom = load_config(rotless_home, quiet=True)
    add_card(cfg_custom, "Clean custom vault card.", tags="global")
    rep_ok = run_lint(cfg_custom)
    assert rep_ok["is_healthy"] is True
    assert rep_ok["insecure_permissions"] == []

    # g+w / o+w (0775) is flagged and fixable to 0755 (not forced to 0700).
    os.chmod(custom_dir, 0o775)  # noqa: S103
    rep_loose = run_lint(cfg_custom)
    assert rep_loose["is_healthy"] is False
    assert rep_loose["insecure_permissions"][0]["name"] == "memories_dir"
    assert rep_loose["insecure_permissions"][0]["expected"] == "0o755"

    fixed = fix_lint_issues(cfg_custom, apply=True)
    assert fixed["applied"] is True
    assert stat.S_IMODE(custom_dir.stat().st_mode) == 0o755
    assert fixed["report"]["is_healthy"] is True

    # Symlinked memories_dir is flagged as symlink_root and never chmodded by --fix.
    sym_dir = tmp_path / "sym-vault"
    sym_dir.symlink_to(custom_dir)
    cfg_path.write_text(f'[storage]\nmemories_dir = "{sym_dir}"\n', encoding="utf-8")
    os.chmod(cfg_path, 0o600)
    cfg_sym = load_config(rotless_home, quiet=True)
    rep_sym = run_lint(cfg_sym)
    assert rep_sym["is_healthy"] is False
    assert any(p.get("reason") == "symlink_root" for p in rep_sym["insecure_permissions"])
    gh = format_lint_github(rep_sym)
    assert "Refusing symlink directory on memories_dir" in gh
    fix_sym = fix_lint_issues(cfg_sym, apply=True)
    assert fix_sym["report"]["is_healthy"] is False


def test_lint_advisory_low_efficacy_and_ungrounded_warnings(
    rotless_home: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import json

    from rotless.config import load_config
    from rotless.store import connect_rw
    from rotless.vault import verify_card

    cfg_path = rotless_home / "config.toml"
    cfg_path.write_text("[lint]\nmin_efficacy_injections = 5\ncheck_ungrounded = false\n", encoding="utf-8")
    os.chmod(cfg_path, 0o600)
    cfg = load_config(rotless_home)

    hurt_card = add_card(cfg, "Bad heuristic.", tags="global", title="Hurt Card", source_session="codex:s1")
    idle_card = add_card(cfg, "Never helped card.", tags="global", title="High Inj Card", source_ref="docs/guide.md")
    ungrounded = add_card(cfg, "Floating advice without provenance.", tags="global", title="Ungrounded Card")
    archived_hurt = add_card(cfg, "Old archived card.", tags="global", title="Archived Card")

    verify_card(cfg, hurt_card["card_id"], verdict="hurt")
    verify_card(cfg, archived_hurt["card_id"], verdict="hurt")
    archive_card(cfg, archived_hurt["card_id"])
    rw = connect_rw(cfg.db_path)
    rw.execute(
        "INSERT INTO card_efficacy(card_id, injections, helped, hurt) VALUES (?, 6, 0, 0)",
        (idle_card["card_id"],),
    )
    rw.commit()
    rw.close()

    # Default run: low_efficacy_warnings active (2 active cards, archived skipped), ungrounded_cards empty, is_healthy True.
    rep = run_lint(cfg)
    assert rep["is_healthy"] is True
    assert rep["issue_count"] == 0
    assert rep["ungrounded_cards"] == []
    by_id = {w["card_id"]: w for w in rep["low_efficacy_warnings"]}
    assert set(by_id.keys()) == {hurt_card["card_id"], idle_card["card_id"]}
    assert by_id[hurt_card["card_id"]]["reason"] == "hurt_exceeds_helped"
    assert by_id[idle_card["card_id"]]["reason"] == "high_injection_no_helped"

    # Opt-in --check-ungrounded via CLI (both --json and --format github), still healthy (exit 0).
    rc = main(["--home", str(rotless_home), "lint", "--check-ungrounded", "--json"])
    assert rc == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["is_healthy"] is True
    assert [u["card_id"] for u in parsed["ungrounded_cards"]] == [ungrounded["card_id"]]

    gh = format_lint_github(parsed)
    assert "::warning" in gh
    assert "title=rotless:low_efficacy_warnings" in gh
    assert "title=rotless:ungrounded_cards" in gh


def test_lint_interactive_guardrails_and_four_category_triage(
    cfg: RotlessConfig,
    fake_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import io

    from rotless.lint import run_interactive_lint
    from rotless.vault import verify_card

    # 1. CLI guardrails: flag conflicts & non-TTY exit 2.
    for bad_args in (
        ["lint", "--interactive", "--fix"],
        ["lint", "--interactive", "--json"],
        ["lint", "--interactive", "--format", "github"],
    ):
        assert main(["--home", str(cfg.data_dir), *bad_args]) == 2
        capsys.readouterr()

    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert main(["--home", str(cfg.data_dir), "lint", "--interactive"]) == 2
    capsys.readouterr()

    # 2. Seed all 4 categories:
    # (a) Stale card that ALSO has a hurt verdict (tests cross-category skip when archived/deleted).
    stale_and_hurt = add_card(cfg, "Old broken tip.", tags="global", title="Stale And Hurt", stale_after="2020-01-01")
    verify_card(cfg, stale_and_hurt["card_id"], verdict="hurt")
    # (b) Stale card to verify with +90d extension.
    stale_verify = add_card(cfg, "Needs renewal.", tags="global", title="Stale Verify", stale_after="2020-01-01")
    # (c) Drifted anchor card to edit via editor_fn.
    drifted = add_card(
        cfg,
        "Anchored rule.",
        tags="ci",
        title="Drifted Card",
        anchors="src/missing_file.py",
        local=True,
        cwd=fake_git_repo,
    )
    # (d) Duplicate pair to supersede [1] by [2].
    dup_a = add_card(cfg, "Duplicate body one.", tags="global", title="SQLite WAL checkpoint policy", force=True)
    dup_b = add_card(cfg, "Duplicate body two.", tags="global", title="SQLite WAL checkpoint rules", force=True)
    # (e) Low-efficacy card to test delete guard (decline 'n', then verify 'v' as helped).
    low_eff = add_card(cfg, "Low efficacy tip.", tags="global", title="Low Efficacy Card")
    verify_card(cfg, low_eff["card_id"], verdict="hurt")
    # (f) Low-efficacy card to actually delete ('d' then 'y').
    del_card = add_card(cfg, "Truly harmful tip.", tags="global", title="Delete Me Card")
    verify_card(cfg, del_card["card_id"], verdict="hurt")

    # Drive answers dynamically by active item ID so the test is immune to
    # wall-clock second boundaries and UUID tie-break ordering in updated_at DESC.
    # Planned actions:
    # - stale_and_hurt -> 'a' (archive; also removes it from low_efficacy_warnings later!)
    # - stale_verify -> 'v', then 'e' (extend +90d)
    # - drifted -> 'e' (editor removes drifted anchor)
    # - duplicate (dup_a, dup_b) -> supersede dup_a by dup_b ('1' or '2' depending on slot)
    # - low_eff -> 'd', 'n' (delete cancelled -> re-prompt), 'v' (verify helped)
    # - del_card -> 'd', 'y' (permanently deleted)
    out_lines: list[str] = []
    pending_inputs: list[str] = []
    current_dup_slots: dict[str, str] = {}

    def _record_output(line: str) -> None:
        out_lines.append(line)
        if "(duplicate_candidates," in line:
            current_dup_slots.clear()
        elif line.startswith("  [1] ") and "[" in line:
            current_dup_slots["1"] = line.rsplit("[", 1)[-1].rstrip("]")
        elif line.startswith("  [2] ") and "[" in line:
            current_dup_slots["2"] = line.rsplit("[", 1)[-1].rstrip("]")
            if dup_a["card_id"] in current_dup_slots.get("1", ""):
                pending_inputs.append("1")
            elif dup_a["card_id"] in current_dup_slots.get("2", ""):
                pending_inputs.append("2")
        elif stale_and_hurt["card_id"] in line and "(stale)" in line:
            pending_inputs.append("a")
        elif stale_verify["card_id"] in line and "(stale)" in line:
            pending_inputs.extend(["v", "e"])
        elif drifted["card_id"] in line and "(drifted_anchors)" in line:
            pending_inputs.append("e")
        elif low_eff["card_id"] in line and "(low_efficacy)" in line:
            pending_inputs.extend(["d", "n", "v"])
        elif del_card["card_id"] in line and "(low_efficacy)" in line:
            pending_inputs.extend(["d", "y"])

    def _fake_editor(text: str) -> str:
        return text.replace('anchors: ["src/missing_file.py"]\n', "")

    res = run_interactive_lint(
        cfg,
        cwd=fake_git_repo,
        input_fn=lambda _prompt: pending_inputs.pop(0),
        output_fn=_record_output,
        editor_fn=_fake_editor,
    )
    assert res["quit_early"] is False
    assert res["counts"] == {
        "verified": 2,
        "edited": 1,
        "archived": 1,
        "superseded": 1,
        "deleted": 1,
        "skipped": 0,
    }
    assert any("Interactive lint summary:" in line for line in out_lines)
    assert not Path(del_card["path"]).exists()
    assert Path(low_eff["path"]).exists()
    assert 'status: "archived"' in Path(stale_and_hurt["path"]).read_text(encoding="utf-8")
    assert 'status: "superseded"' in Path(dup_a["path"]).read_text(encoding="utf-8")
    assert Path(dup_b["path"]).exists()
    assert "2020-01-01" not in Path(stale_verify["path"]).read_text(encoding="utf-8")
    assert "missing_file.py" not in Path(drifted["path"]).read_text(encoding="utf-8")
    # Verify remaining lint report is clean!
    after = run_lint(cfg, cwd=fake_git_repo)
    assert after["is_healthy"] is True
    assert after["low_efficacy_warnings"] == []


def test_lint_local_interactive_trust_gate_and_auto_sync(
    cfg: RotlessConfig,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from rotless.fs_atomic import sha256_text
    from rotless.lint import run_interactive_lint
    from rotless.store import connect_rw, trust_project

    repo = tmp_path / "local-lint-repo"
    (repo / ".git").mkdir(parents=True)
    mem_dir = repo / ".rotless" / "memories"
    mem_dir.mkdir(parents=True)
    card_path = mem_dir / "stale-local.md"
    card_path.write_text(
        '---\n'
        'id: "local-stale-01"\n'
        'title: "Unsynced Local Stale Card"\n'
        'type: "learning"\n'
        'tags: ["ci"]\n'
        'status: "stable"\n'
        'stale_after: "2020-01-01"\n'
        'created_at: "2020-01-01T00:00:00Z"\n'
        'updated_at: "2020-01-01T00:00:00Z"\n'
        '---\n\n'
        'Local stale rule body.\n',
        encoding="utf-8",
    )

    # 1. Untrusted repo must fail fast (Python API ValueError and CLI exit 2).
    with pytest.raises(ValueError, match="rotless trust"):
        run_interactive_lint(cfg, local_only=True, cwd=repo, input_fn=lambda _: "q", output_fn=lambda _: None)

    monkeypatch.chdir(repo)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    rc = main(["--home", str(cfg.data_dir), "lint", "--local", "--interactive"])
    assert rc == 2
    assert "rotless trust" in capsys.readouterr().err

    # 2. Trust repo (WITHOUT running sync beforehand); local interactive auto-syncs and completes CAS verify.
    rw = connect_rw(cfg.db_path)
    trust_project(rw, repo, sha256_text(str((repo / ".git").resolve()))[:8], repo.name)
    rw.commit()
    rw.close()

    answers = iter(["v", "c"])
    out_lines: list[str] = []
    res = run_interactive_lint(
        cfg,
        local_only=True,
        cwd=repo,
        input_fn=lambda _p: next(answers),
        output_fn=out_lines.append,
    )
    assert res["quit_early"] is False
    assert res["counts"]["verified"] == 1
    assert "stale_after" not in card_path.read_text(encoding="utf-8")


def test_lint_interactive_delete_eof_kbint_edit_retry_and_branches(
    cfg: RotlessConfig,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from rotless.lint import run_interactive_lint
    from rotless.vault import verify_card

    # 1. EOF at [d]elete confirmation must quit immediately (not loop back to prompt).
    c1 = add_card(cfg, "Stale card for EOF delete test.", tags="global", title="EOF Delete Card", stale_after="2020-01-01")
    prompts_seen: list[str] = []

    def _eof_on_confirm(prompt: str) -> str:
        prompts_seen.append(prompt)
        if len(prompts_seen) == 1:
            return "d"
        raise EOFError

    res_eof = run_interactive_lint(cfg, input_fn=_eof_on_confirm, output_fn=lambda _: None)
    assert res_eof["quit_early"] is True
    assert len(prompts_seen) == 2
    assert Path(c1["path"]).exists()

    # 2. KeyboardInterrupt at [d]elete confirmation must propagate (and CLI main exits 130).
    kb_calls = 0

    def _kbint_on_confirm(_prompt: str) -> str:
        nonlocal kb_calls
        kb_calls += 1
        if kb_calls == 1:
            return "d"
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        run_interactive_lint(cfg, input_fn=_kbint_on_confirm, output_fn=lambda _: None)

    kb_calls = 0
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", _kbint_on_confirm)
    assert main(["--home", str(cfg.data_dir), "lint", "--interactive"]) == 130
    capsys.readouterr()

    # 3. Low-efficacy card with expired stale_after (bypassing stale queue via [k]skip first) extracts real date on [v] -> [c].
    verify_card(cfg, c1["card_id"], verdict="hurt")
    seen_stale_prompts: list[str] = []
    # Item 1 (stale): [k]skip -> Item 2 (low_efficacy): [v]erify -> prompts with '2020-01-01' -> [c]lear stale.
    seq = iter(["k", "v", "c"])

    def _capture_prompt(p: str) -> str:
        seen_stale_prompts.append(p)
        return next(seq)

    res_low = run_interactive_lint(cfg, input_fn=_capture_prompt, output_fn=lambda _: None)
    assert res_low["counts"]["skipped"] == 1
    assert res_low["counts"]["verified"] == 1
    assert any("2020-01-01" in p for p in seen_stale_prompts)
    assert not any("'expired'" in p for p in seen_stale_prompts)

    # 4. Interactive [e]dit: ValueError retries on prompt; transitioning status -> archived adds to removed_ids.
    c_edit = add_card(
        cfg,
        "Card for edit retry and demote.",
        tags="global",
        title="SQLite retry card alpha",
        stale_after="2020-01-01",
    )
    verify_card(cfg, c_edit["card_id"], verdict="hurt")
    edit_attempts = 0

    def _retry_then_archive_editor(text: str) -> str:
        nonlocal edit_attempts
        edit_attempts += 1
        if edit_attempts == 1:
            return text.replace('status: "stable"', 'priority: "invalid-prio"\nstatus: "stable"')
        return text.replace('status: "stable"', 'status: "archived"')

    edit_ans = iter(["e", "e"])
    edit_out: list[str] = []
    res_edit = run_interactive_lint(
        cfg,
        input_fn=lambda _p: next(edit_ans),
        output_fn=edit_out.append,
        editor_fn=_retry_then_archive_editor,
    )
    assert edit_attempts == 2
    assert any("Error:" in line for line in edit_out)
    assert res_edit["counts"]["edited"] == 1
    # Because c_edit was archived via [e]dit, it must be skipped when low_efficacy queue item is reached.
    assert res_edit["counts"]["skipped"] == 0

    # 5. Duplicate pair branches: [2] supersede-2-by-1, [a] archive, [d] delete, and [q] quit.
    from rotless.store import connect_rw

    da1 = add_card(cfg, "Dup pair one alpha.", tags="global", title="Postgres vacuum threshold tuning alpha", force=True)
    da2 = add_card(cfg, "Dup pair one beta.", tags="global", title="Postgres vacuum threshold tuning beta", force=True)
    db1 = add_card(cfg, "Dup pair two alpha.", tags="global", title="Redis eviction policy config alpha", force=True)
    db2 = add_card(cfg, "Dup pair two beta.", tags="global", title="Redis eviction policy config beta", force=True)
    dc1 = add_card(cfg, "Dup pair three alpha.", tags="global", title="Nginx keepalive timeout settings alpha", force=True)
    dc2 = add_card(cfg, "Dup pair three beta.", tags="global", title="Nginx keepalive timeout settings beta", force=True)
    dd1 = add_card(cfg, "Dup pair four alpha.", tags="global", title="Docker buildx cache mount alpha", force=True)
    dd2 = add_card(cfg, "Dup pair four beta.", tags="global", title="Docker buildx cache mount beta", force=True)

    # Pin deterministic updated_at timestamps so pair order (da -> db -> dc -> dd) is immune to clock ticks.
    rw = connect_rw(cfg.db_path)
    for ts, pair in (
        ("2026-01-04T00:00:00Z", (da1, da2)),
        ("2026-01-03T00:00:00Z", (db1, db2)),
        ("2026-01-02T00:00:00Z", (dc1, dc2)),
        ("2026-01-01T00:00:00Z", (dd1, dd2)),
    ):
        for card in pair:
            rw.execute("UPDATE documents SET updated_at = ? WHERE card_id = ?", (ts, card["card_id"]))
    rw.commit()
    rw.close()

    # Pair 1: [2] supersede doc_b by doc_a; Pair 2: [a] -> [1] archive; Pair 3: [d] -> [2] -> [y] delete; Pair 4: [q] quit.
    dup_ans = iter(["2", "a", "1", "d", "2", "y", "q"])
    res_dup = run_interactive_lint(cfg, input_fn=lambda _p: next(dup_ans), output_fn=lambda _: None)
    assert res_dup["quit_early"] is True
    assert res_dup["counts"]["superseded"] == 1
    assert res_dup["counts"]["archived"] == 1
    assert res_dup["counts"]["deleted"] == 1
    assert Path(da1["path"]).exists()
    assert Path(da2["path"]).exists()
    assert 'status: "superseded"' in (
        Path(da1["path"]).read_text(encoding="utf-8") + Path(da2["path"]).read_text(encoding="utf-8")
    )
    assert 'status: "archived"' in (
        Path(db1["path"]).read_text(encoding="utf-8") + Path(db2["path"]).read_text(encoding="utf-8")
    )
    assert not (Path(dc1["path"]).exists() and Path(dc2["path"]).exists())
    assert Path(dd1["path"]).exists()


def test_lint_removed_frontmatter_no_sync_config_and_anchors_grounded(
    rotless_home: Path,
    fake_git_repo: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from rotless.config import load_config

    # 1. Invalid [lint] config keys warn on stderr and fall back safely; valid check_ungrounded = true takes effect.
    cfg_path = rotless_home / "config.toml"
    cfg_path.write_text(
        '[lint]\nmin_efficacy_injections = 0\ncheck_ungrounded = "yes"\n',
        encoding="utf-8",
    )
    os.chmod(cfg_path, 0o600)
    bad_cfg = load_config(rotless_home)
    err = capsys.readouterr().err
    assert "min_efficacy_injections" in err
    assert "check_ungrounded" in err
    assert bad_cfg.lint.min_efficacy_injections == 10
    assert bad_cfg.lint.check_ungrounded is False

    cfg_path.write_text("[lint]\ncheck_ungrounded = true\n", encoding="utf-8")
    os.chmod(cfg_path, 0o600)
    cfg = load_config(rotless_home)
    assert cfg.lint.check_ungrounded is True

    # 2. Anchors-only card (no source_session, no source_ref) counts as grounded.
    src_file = fake_git_repo / "app.py"
    src_file.write_text("def handler():\n    return 1\n", encoding="utf-8")
    anchored_only = add_card(
        cfg,
        "Grounded strictly via code anchor.",
        tags="core",
        title="Anchored Grounded Card",
        anchors="app.py::handler",
        local=True,
        cwd=fake_git_repo,
    )

    # 3. Card with source_session, anchors, and priority='pinned' edited on disk to remove those keys (NO sync!).
    stale_db_card = add_card(
        cfg,
        "Card whose metadata keys will be removed on disk.",
        tags="core",
        title="Key Removal Card",
        priority="pinned",
        anchors="missing_before_delete.py",
        source_session="codex:s99",
        source_ref="docs/old.md",
        local=True,
        cwd=fake_git_repo,
    )
    cpath = Path(stale_db_card["path"])
    raw = cpath.read_text(encoding="utf-8")
    stripped = "\n".join(
        line
        for line in raw.splitlines()
        if not line.startswith(("anchors:", "priority:", "source_session:", "source_ref:"))
    ) + "\n"
    cpath.write_text(stripped, encoding="utf-8")

    # Run lint WITHOUT syncing: stale SQLite anchors/priority/source_session/source_ref must be cleared by disk audit.
    rep = run_lint(cfg, cwd=fake_git_repo)
    assert rep["drifted_anchors"] == []
    ungrounded_ids = {u["card_id"] for u in rep["ungrounded_cards"]}
    assert stale_db_card["card_id"] in ungrounded_ids
    assert anchored_only["card_id"] not in ungrounded_ids

    # 4. CLI error hygiene: _cmd_init catches OSError; _cmd_sync and _cmd_search catch TimeoutError -> exit 2.
    bad_file = rotless_home / "not-a-dir"
    bad_file.write_text("blocker", encoding="utf-8")
    cfg_path.write_text(f'[storage]\nmemories_dir = "{bad_file}"\n', encoding="utf-8")
    os.chmod(cfg_path, 0o600)
    assert main(["--home", str(rotless_home), "init", "-y", "--no-scan"]) == 2
    assert "Error:" in capsys.readouterr().err

    cfg_path.write_text("", encoding="utf-8")
    os.chmod(cfg_path, 0o600)
    monkeypatch.setattr("rotless.sync.run_sync", lambda *_a, **_k: (_ for _ in ()).throw(TimeoutError("lock busy")))
    assert main(["--home", str(rotless_home), "sync"]) == 2
    assert "lock busy" in capsys.readouterr().err

    monkeypatch.setattr("rotless.sync.maybe_auto_sync", lambda *_a, **_k: (_ for _ in ()).throw(TimeoutError("lock busy")))
    assert main(["--home", str(rotless_home), "search", "hello"]) == 2
    assert "lock busy" in capsys.readouterr().err
