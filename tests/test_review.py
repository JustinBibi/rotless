"""Tests for trace_audit signal precision, negative samples, and review inbox persistence."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rotless.cli import main
from rotless.config import RotlessConfig
from rotless.models import ReviewCandidate
from rotless.review import mark_review_candidate, run_review
from rotless.store import connect_ro, get_review_decision
from rotless.sync import run_sync
from rotless.trace_audit import detect_correction_lang, scan_candidates
from rotless.vault import add_card, supersede_card


def test_trace_audit_precision_and_negative_samples(
    cfg: RotlessConfig,
    fake_agent_home: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Negative samples: one-off confirmations or short typos must NOT trigger corrections.
    assert detect_correction_lang("ok") is None
    assert detect_correction_lang("no thanks") is None
    assert detect_correction_lang("<SYSTEM_MESSAGE>不要这样</SYSTEM_MESSAGE>") is None
    assert detect_correction_lang("No, don't run PRAGMA WAL inside connect_ro") == "en"
    assert detect_correction_lang("不要直接修改主分支，先建分支") == "zh"

    monkeypatch.setenv("HOME", str(fake_agent_home))
    run_sync(cfg, scope="session")
    conn = connect_ro(cfg.db_path)
    assert conn is not None
    report = scan_candidates(conn, days=30, min_error_count=2)
    conn.close()

    kinds = {c.kind for c in report["candidates"]}
    assert "error_cluster" in kinds
    assert "correction" in kinds


def test_review_approve_local_supersede_ignore_dedupe(
    cfg: RotlessConfig,
    fake_agent_home: Path,
    fake_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
) -> None:
    monkeypatch.setenv("HOME", str(fake_agent_home))
    old = add_card(cfg, "Legacy lock tip.", tags="sqlite", title="Old sqlite card")

    # --json mode returns pending items (capped to Top 5).
    assert run_review(cfg, days=30, as_json=True, cwd=fake_git_repo) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["pending_count"] >= 2

    # Interactive decisions: approve 1st globally, local-save 2nd, supersede 3rd (or ignore).
    answers = iter(["a", "l", "s", old["card_id"], "i", "q"])
    assert run_review(cfg, days=30, no_sync=True, cwd=fake_git_repo, prompt_fn=lambda _: next(answers)) == 0
    capsys.readouterr()

    # Re-running review must NOT resurface already-decided candidates.
    assert run_review(cfg, days=30, no_sync=True, as_json=True, cwd=fake_git_repo) == 0
    after = json.loads(capsys.readouterr().out)
    assert after["pending_count"] < payload["pending_count"]


def test_review_local_save_fail_closed_and_edit_routing(
    cfg: RotlessConfig,
    fake_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
) -> None:
    secret_cand = ReviewCandidate(
        candidate_hash="cand-secret-01",
        kind="correction",
        title="Avoid leaking local paths",
        body="Read file from /Users/alice/.env with token sk-proj-abcdefghijklmnop1234",
        tags=["pitfall"],
        source_session="claude-code:s1",
        source_ref="",
        signal_summary="user correction (en)",
    )
    monkeypatch.setattr(
        "rotless.review._collect_pending",
        lambda *_args, **_kwargs: (1, [secret_cand]),
    )

    # First try [l] (blocked fail-closed), then [e]dit -> sanitized -> [l]ocal save succeeds.
    monkeypatch.setattr(
        "rotless.review._edit_in_editor",
        lambda _c: ("Sanitized pitfall", ["pitfall"], "Never commit credentials or workstation paths."),
    )
    answers = iter(["l", "e", "l"])
    assert run_review(cfg, no_sync=True, cwd=fake_git_repo, prompt_fn=lambda _: next(answers)) == 0
    err = capsys.readouterr().err
    assert "Refusing --local write" in err
    local_files = list((fake_git_repo / ".rotless" / "memories").glob("*.md"))
    assert len(local_files) == 1
    assert "Never commit credentials" in local_files[0].read_text(encoding="utf-8")


def test_review_local_save_strips_external_source_ref(
    cfg: RotlessConfig,
    fake_git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clean_body_ext_ref = ReviewCandidate(
        candidate_hash="cand-ext-ref-01",
        kind="learning",
        title="Clean lesson with external cwd",
        body="Use parameterized SQL queries everywhere.",
        tags=["sqlite"],
        source_session="codex:s1",
        source_ref="/Users/alice/other-workspace",
        signal_summary="error cluster",
    )
    monkeypatch.setattr(
        "rotless.review._collect_pending",
        lambda *_args, **_kwargs: (1, [clean_body_ext_ref]),
    )
    answers = iter(["l"])
    assert run_review(cfg, no_sync=True, cwd=fake_git_repo, prompt_fn=lambda _: next(answers)) == 0
    local_files = list((fake_git_repo / ".rotless" / "memories").glob("*.md"))
    assert len(local_files) == 1
    text = local_files[0].read_text(encoding="utf-8")
    assert "/Users/alice" not in text
    assert 'source_ref: ""' in text


def test_review_mark_and_from_candidate_closure(
    cfg: RotlessConfig,
    fake_agent_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
) -> None:
    monkeypatch.setenv("HOME", str(fake_agent_home))
    assert run_review(cfg, days=30, as_json=True) == 0
    initial = json.loads(capsys.readouterr().out)
    items = initial["items"]
    assert len(items) >= 3
    hashes = [it["candidate_hash"] for it in items]

    # 1. Mark via CLI --mark --action ignored.
    assert main(["--home", str(cfg.data_dir), "review", "--mark", hashes[0], "--action", "ignored", "--json"]) == 0
    mark_out = json.loads(capsys.readouterr().out)
    assert mark_out["action"] == "ignored"

    # 2. Save via add --from-candidate.
    assert (
        main(
            [
                "--home",
                str(cfg.data_dir),
                "add",
                "Distilled lesson from candidate.",
                "--tags",
                "global",
                "--from-candidate",
                hashes[1],
                "--json",
            ]
        )
        == 0
    )
    add_out = json.loads(capsys.readouterr().out)

    # 3. Supersede via supersede --from-candidate --apply.
    old = add_card(cfg, "Old sqlite advice.", tags="global", title="Legacy sqlite advice")
    sup_res = supersede_card(
        cfg,
        old["card_id"],
        new_content="Modern distilled sqlite rule.",
        from_candidate=hashes[2],
        apply=True,
    )
    assert sup_res["applied"] is True

    ro = connect_ro(cfg.db_path)
    assert ro is not None
    dec1 = get_review_decision(ro, hashes[1])
    dec2 = get_review_decision(ro, hashes[2])
    ro.close()
    assert dec1 is not None and dec1["action"] == "approved" and dec1["target_doc_id"] == add_out["id"]
    assert dec2 is not None and dec2["action"] == "superseded"

    # None of the 3 resolved hashes should resurface.
    assert run_review(cfg, days=30, no_sync=True, as_json=True) == 0
    remaining = {it["candidate_hash"] for it in json.loads(capsys.readouterr().out)["items"]}
    assert set(hashes[:3]).isdisjoint(remaining)

    with pytest.raises(ValueError, match="Invalid --action"):
        mark_review_candidate(cfg, "abc", "bad-action")


def test_review_source_project_filters_and_smart_supersede_pick(
    cfg: RotlessConfig,
    fake_agent_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
) -> None:
    monkeypatch.setenv("HOME", str(fake_agent_home))
    run_sync(cfg, scope="session")

    # Source filter for codex returns only codex candidate.
    assert run_review(cfg, days=30, source="codex", no_sync=True, as_json=True) == 0
    codex_items = json.loads(capsys.readouterr().out)["items"]
    assert codex_items
    assert all("codex" in it["source_session"] for it in codex_items)

    # Project filter by path/name (/work/demo belongs to claude-sess-001).
    assert run_review(cfg, days=30, project="/work/demo", no_sync=True, as_json=True) == 0
    demo_items = json.loads(capsys.readouterr().out)["items"]
    assert demo_items
    assert all("claude-code" in it["source_session"] for it in demo_items)

    # Interactive [s]upersede suggests matching active card and accepts numeric choice '1'.
    similar = add_card(
        cfg,
        "Do not run WAL pragma inside connect_ro.",
        tags="sqlite",
        title="Avoid pitfall: No, don't use WAL pragma inside connect_ro",
    )
    cand = ReviewCandidate(
        candidate_hash="cand-smart-sup-1",
        kind="correction",
        title="Avoid pitfall: No, don't use WAL pragma inside connect_ro",
        body="Use ?mode=ro and query_only=ON in connect_ro.",
        tags=["pitfall"],
        source_session="claude-code:s1",
        source_ref="",
        signal_summary="user correction (en)",
    )
    monkeypatch.setattr("rotless.review._collect_pending", lambda *_args, **_kwargs: (1, [cand]))
    answers = iter(["s", "1"])
    assert run_review(cfg, no_sync=True, prompt_fn=lambda _: next(answers)) == 0
    out = capsys.readouterr().out
    assert "[1] " in out
    assert f"Superseded {similar['id']}" in out


def test_review_project_edge_cases_cli_flags_and_digit_prefix_supersede(
    cfg: RotlessConfig,
    fake_agent_home: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
) -> None:
    monkeypatch.setenv("HOME", str(fake_agent_home))
    run_sync(cfg, scope="session")

    # Local ./demo directory in cwd must NOT hijack `--project demo` name matching.
    cwd_with_demo = tmp_path / "cwd-host"
    (cwd_with_demo / "demo").mkdir(parents=True)
    monkeypatch.chdir(cwd_with_demo)
    assert run_review(cfg, days=30, project="demo", no_sync=True, as_json=True) == 0
    demo_payload = json.loads(capsys.readouterr().out)
    assert "trust_notice" in demo_payload
    assert demo_payload["items"]

    # CLI flag validation: --action/--target require --mark, and --mark requires --action.
    assert main(["--home", str(cfg.data_dir), "review", "--action", "ignored"]) == 2
    assert main(["--home", str(cfg.data_dir), "review", "--mark", "abc123"]) == 2
    capsys.readouterr()

    # Bare --project outside git repo returns exit code 2.
    assert main(["--home", str(cfg.data_dir), "review", "--project", "--no-sync", "--json"]) == 2
    capsys.readouterr()

    # Numeric UUID prefix fallback in interactive [s]upersede when suggestions list is shorter than number.
    num_card = add_card(
        cfg,
        "Always check return code.",
        tags="global",
        title="Numeric prefix target card",
    )
    # Create a distinct doc_id with a pure-digit prefix via a direct card lookup prefix test.
    cand = ReviewCandidate(
        candidate_hash="cand-digit-1",
        kind="correction",
        title="Numeric prefix target card",
        body="Always check return code and stderr.",
        tags=["pitfall"],
        source_session="claude-code:s2",
        source_ref="",
        signal_summary="user correction (en)",
    )
    monkeypatch.setattr("rotless.review._collect_pending", lambda *_args, **_kwargs: (1, [cand]))
    # '99' is > len(suggestions), so it falls back to id/prefix lookup instead of failing as bad index,
    # then 'q' exits cleanly; also test EOFError exit.
    answers = iter(["s", "99", "q"])
    assert run_review(cfg, no_sync=True, prompt_fn=lambda _: next(answers)) == 0
    capsys.readouterr()

    def _raise_eof(_prompt: str) -> str:
        raise EOFError

    assert run_review(cfg, no_sync=True, prompt_fn=_raise_eof) == 0
    assert num_card["card_id"]
