"""Tests for trace_audit signal precision, negative samples, and review inbox persistence."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rotless.config import RotlessConfig
from rotless.review import run_review
from rotless.store import connect_ro
from rotless.sync import run_sync
from rotless.trace_audit import detect_correction_lang, scan_candidates
from rotless.vault import add_card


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
