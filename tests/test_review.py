"""Tests for trace_audit signal precision, negative samples, and review inbox persistence."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rotless.cli import main
from rotless.config import RotlessConfig
from rotless.fs_atomic import sha256_text
from rotless.models import ChunkSpec, DocSpec, ReviewCandidate
from rotless.review import _edit_in_editor, mark_review_candidate, run_review
from rotless.store import connect_ro, connect_rw, get_review_decision, upsert_document
from rotless.sync import run_sync
from rotless.trace_audit import (
    _find_paired_resolution,
    _flatten_session_turns,
    _format_inline_code,
    _is_assistant_resolution,
    _is_user_resolution_confirm,
    _normalize_error_sig,
    detect_correction_lang,
    scan_candidates,
)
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


def _insert_session_doc(
    cfg: RotlessConfig,
    *,
    session_id: str,
    chunks_text: list[str],
    source: str = "claude-code",
    source_ref: str = "/work/demo",
    updated_at: str = "2026-12-10T10:00:00Z",
) -> None:
    """Insert a synthetic indexed session document with explicit turn chunks into SQLite."""
    conn = connect_rw(cfg.db_path)
    try:
        chunks = [
            ChunkSpec(
                chunk_idx=idx,
                turn_start=None,
                turn_end=None,
                timestamp=updated_at,
                raw_text=text,
                text_hash=sha256_text(text),
            )
            for idx, text in enumerate(chunks_text)
        ]
        doc = DocSpec(
            doc_id=f"sess:{source}:{session_id}",
            card_id=session_id,
            scope="session",
            origin="session",
            project_root="",
            repo_key="",
            source=source,
            title=f"Session {session_id}",
            path="",
            tags=[source],
            source_session=f"{source}:{session_id}",
            source_ref=source_ref,
            mtime=1765360800.0,
            content_hash=sha256_text("\n".join(chunks_text)),
            updated_at=updated_at,
            chunks=chunks,
        )
        upsert_document(conn, doc)
        conn.commit()
    finally:
        conn.close()


def test_find_paired_resolution_window_cues_negations_and_redaction() -> None:
    err_sig = _normalize_error_sig("sqlite3.OperationalError: database is locked")

    # 1. Exact window=6 boundary: +6 matches, +7 does NOT match.
    base_turns = [
        (0, "assistant", "sqlite3.OperationalError: database is locked"),
        (1, "user", "Check connection flags"),
        (2, "assistant", "Inspecting conn.py"),
        (3, "user", "Still checking?"),
        (4, "assistant", "Reading WAL settings"),
        (5, "user", "Try mode=ro"),
        (6, "assistant", "Switched connect_ro to URI ?mode=ro. Command exited with code 0."),
    ]
    matched = _find_paired_resolution(base_turns, 0, err_sig, window=6)
    assert matched is not None
    assert matched[0] == 6
    assert "mode=ro" in matched[1]

    too_far_turns = [
        *base_turns[:6],
        (6, "user", "Any update?"),
        (7, "assistant", "Switched connect_ro to URI ?mode=ro. Command exited with code 0."),
    ]
    assert _find_paired_resolution(too_far_turns, 0, err_sig, window=6) is None

    # 2. Rejects recurring error, bare non-substantive cues, negated cues, and non-zero exits.
    noisy_turns = [
        (0, "assistant", "sqlite3.OperationalError: database is locked"),
        (1, "assistant", "Fixed."),
        (2, "assistant", "通过"),
        (3, "assistant", "Still not fixed after retrying busy_timeout."),
        (4, "assistant", "Command exited with code 1\n1 failed, 2 passed"),
        (5, "assistant", "Tried fixed query but sqlite3.OperationalError: database is locked"),
        (6, "assistant", "已修复：改用 mode=ro 只读模式连接，测试通过。"),
    ]
    zh_match = _find_paired_resolution(noisy_turns, 0, err_sig, window=6)
    assert zh_match is not None
    assert zh_match[0] == 6
    assert "mode=ro" in zh_match[1]

    # 3. User confirmation paired with preceding assistant action turn (EN and ZH).
    user_confirm_turns = [
        (10, "assistant", "sqlite3.OperationalError: database is locked"),
        (11, "user", "works now"),  # No preceding assistant action turn -> ignored
        (12, "assistant", "Removed PRAGMA journal_mode=WAL from connect_ro and kept query_only=ON."),
        (13, "user", "not fixed yet"),  # Negation -> ignored
        (14, "user", "可以了，现在不会锁库了"),
    ]
    paired_user = _find_paired_resolution(user_confirm_turns, 0, err_sig, window=6)
    assert paired_user is not None
    assert paired_user[0] == 12
    assert "query_only=ON" in paired_user[1]

    # 4. Secret redaction, invisible Unicode stripping, and <= 280 char cap.
    long_secret_turn = (
        "Updated auth with \u200bsk-proj-abcdefghijklmnop1234 and Bearer supersecrettoken12345678\u202e; "
        "all tests passed after rotating the client config. " + ("detail " * 60)
    )
    redacted_turns = [
        (1, "assistant", "sqlite3.OperationalError: database is locked"),
        (2, "assistant", long_secret_turn),
    ]
    sanitized = _find_paired_resolution(redacted_turns, 0, err_sig, window=6)
    assert sanitized is not None
    assert len(sanitized[1]) <= 280
    assert "sk-proj-" not in sanitized[1]
    assert "supersecrettoken12345678" not in sanitized[1]
    assert "\u200b" not in sanitized[1]
    assert "\u202e" not in sanitized[1]
    assert "[REDACTED]" in sanitized[1]


def test_paired_ranking_cross_chunk_flattening_and_cle_json_fields(
    cfg: RotlessConfig,
    capsys,
) -> None:
    # Unpaired cluster: 5x across 2 sessions (higher count & more sessions, NO resolution).
    _insert_session_doc(
        cfg,
        session_id="unpaired-a",
        updated_at="2026-12-12T10:00:00Z",
        chunks_text=[
            "[1 | 2026-12-12T10:00:00Z | assistant]\nTimeoutError: upstream gateway timed out\n\n"
            "[2 | 2026-12-12T10:00:05Z | assistant]\nTimeoutError: upstream gateway timed out\n\n"
            "[3 | 2026-12-12T10:00:10Z | assistant]\nTimeoutError: upstream gateway timed out"
        ],
    )
    _insert_session_doc(
        cfg,
        session_id="unpaired-b",
        updated_at="2026-12-12T11:00:00Z",
        chunks_text=[
            "[1 | 2026-12-12T11:00:00Z | assistant]\nTimeoutError: upstream gateway timed out\n\n"
            "[2 | 2026-12-12T11:00:05Z | assistant]\nTimeoutError: upstream gateway timed out"
        ],
    )

    # Paired cluster: only 2x in 1 session, split across 2 chunks (error in chunk 0, fix in chunk 1),
    # plus a single-occurrence error (count=1, paired) that must stay filtered by min_error_count=2.
    _insert_session_doc(
        cfg,
        session_id="paired-cross-chunk",
        updated_at="2026-12-11T10:00:00Z",
        chunks_text=[
            "[1 | 2026-12-11T10:00:00Z | assistant]\nPermissionError: cannot write cache dir\n\n"
            "[2 | 2026-12-11T10:00:05Z | user]\nNo, don't write temp files into /etc\n\n"
            "[3 | 2026-12-11T10:00:10Z | assistant]\nPermissionError: cannot write cache dir",
            "[4 | 2026-12-11T10:00:15Z | assistant]\n"
            "Redirected cache path to XDG_CACHE_HOME with token sk-proj-secretvalue987654321; all tests passed.\n\n"
            "[5 | 2026-12-11T10:00:20Z | assistant]\nFileNotFoundError: one-off missing fixture\n\n"
            "[6 | 2026-12-11T10:00:25Z | assistant]\nCreated missing fixture file; resolved and passed.",
        ],
    )

    conn = connect_ro(cfg.db_path)
    assert conn is not None
    report = scan_candidates(conn, days=30, min_error_count=2)
    conn.close()

    error_cands = [c for c in report["candidates"] if c.kind == "error_cluster"]
    assert len(error_cands) == 2  # FileNotFoundError (count=1) excluded by min_error_count=2

    # Paired cluster MUST rank ahead of higher-count unpaired cluster.
    first, second = error_cands[0], error_cands[1]
    assert "PermissionError" in first.title
    assert first.resolution_turn == 4
    assert "XDG_CACHE_HOME" in first.lesson
    assert "sk-proj-" not in first.lesson and "sk-proj-" not in first.body
    assert "[REDACTED]" in first.lesson
    assert "## Cue\n" in first.body
    assert "## Lesson\n" in first.body
    assert "## Evidence\n" in first.body
    assert "turns `#3` -> `#4`" in first.evidence

    assert "TimeoutError" in second.title
    assert second.resolution_turn is None
    assert second.lesson == ""
    assert "<!-- TODO: actionable defensive check to prevent recurrence -->" in second.body
    assert "## Cue\n" in second.body and "## Evidence\n" in second.body

    corr_cands = [c for c in report["candidates"] if c.kind == "correction"]
    assert len(corr_cands) == 1
    assert corr_cands[0].resolution_turn == 4
    assert "## Cue\n" in corr_cands[0].body and "## Lesson\n" in corr_cands[0].body and "## Evidence\n" in corr_cands[0].body

    # Verify --json exposes all structured ReviewCandidate fields.
    assert run_review(cfg, days=30, no_sync=True, as_json=True) == 0
    payload = json.loads(capsys.readouterr().out)
    first_json = payload["items"][0]
    assert first_json["cue"] == first.cue
    assert first_json["lesson"] == first.lesson
    assert first_json["evidence"] == first.evidence
    assert first_json["resolution_turn"] == 4


def test_review_interactive_and_editor_render_full_cle_draft(
    cfg: RotlessConfig,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
) -> None:
    cue = "Recurring failure (3x across 2 session(s)): " + ("sqlite lock contention " * 8).strip()
    lesson = "Open read-only SQLite handles with ?mode=ro and PRAGMA query_only=ON. " + ("verified " * 20).strip()
    evidence = "- Session: `claude-code:s9` (turns `#2` -> `#4`)\n- Signal: `sqlite3.OperationalError: database is locked`"
    body = f"## Cue\n{cue}\n\n## Lesson\n{lesson}\n\n## Evidence\n{evidence}"
    assert len(body) > 500

    cand = ReviewCandidate(
        candidate_hash="cand-cle-preview-1",
        kind="error_cluster",
        title="Recurring failure: sqlite3.OperationalError: database is locked",
        body=body,
        tags=["debugging", "claude-code"],
        source_session="claude-code:s9",
        source_ref="",
        signal_summary="3x across 2 session(s) (paired fix at turn #4)",
        count=3,
        session_count=2,
        cue=cue,
        lesson=lesson,
        evidence=evidence,
        resolution_turn=4,
    )
    monkeypatch.setattr("rotless.review._collect_pending", lambda *_args, **_kwargs: (1, [cand]))
    answers = iter(["q"])
    assert run_review(cfg, no_sync=True, prompt_fn=lambda _: next(answers)) == 0
    out = capsys.readouterr().out
    assert "## Cue" in out
    assert "## Lesson" in out
    assert "## Evidence" in out
    assert "turns `#2` -> `#4`" in out

    # Editor template round-trips Cue - Lesson - Evidence cleanly.
    captured: list[str] = []

    def _fake_editor(template: str, **_kwargs) -> str:
        captured.append(template)
        return template

    monkeypatch.setattr("rotless.review.launch_temp_editor", _fake_editor)
    edited = _edit_in_editor(cand)
    assert edited is not None
    assert captured and "## Cue" in captured[0] and "## Evidence" in captured[0]
    e_title, e_tags, e_body = edited
    assert e_title == cand.title
    assert e_tags == cand.tags
    assert e_body == body


def test_trace_audit_long_turns_overlap_dedupe_and_exit_code_ordering(cfg: RotlessConfig) -> None:
    from rotless.sources import make_chunks

    # 1. Long turn (>750 chars) split into overlapping continuation chunks must retain error & resolution past char 750.
    long_err_entry = (
        "[1 | 2026-12-12T10:00:00Z | assistant]\n"
        + ("Investigating packaging environment details and dependency tree. " * 14)
        + "\nCommand exited with code 1\nModuleNotFoundError: No module named 'rotless_missing_dep'"
    )
    long_res_entry = (
        "[2 | 2026-12-12T10:01:00Z | assistant]\n"
        + ("Rebuilding virtual environment and checking editable package metadata. " * 14)
        + "\nInstalled package in editable mode; Command exited with code 0 and all tests passed."
    )
    assert len(long_err_entry) > 900
    assert len(long_res_entry) > 900

    err_chunks = make_chunks(long_err_entry, chunk_chars=750, chunk_overlap=120)
    res_chunks = make_chunks(long_res_entry, chunk_chars=750, chunk_overlap=120)
    assert len(err_chunks) >= 2 and len(res_chunks) >= 2

    # Second session repeats the exact same long error so min_error_count=2 is satisfied via 2 real occurrences.
    _insert_session_doc(
        cfg,
        session_id="long-turn-a",
        updated_at="2026-12-12T10:00:00Z",
        chunks_text=[c.raw_text for c in err_chunks] + [c.raw_text for c in res_chunks],
    )
    _insert_session_doc(
        cfg,
        session_id="long-turn-b",
        updated_at="2026-12-12T10:05:00Z",
        chunks_text=[c.raw_text for c in err_chunks],
    )

    # 2. Overlapping chunks (both intra-turn and >400-char multi-turn overlap) must NOT double-count errors.
    shared_turn_2 = (
        "[2 | 2026-12-12T11:00:05Z | assistant]\n"
        + ("padding line for large overlap window " * 12)
        + "\nValueError: unique overlap error should count once"
    )
    shared_turn_3 = "[3 | 2026-12-12T11:00:10Z | user]\nChecking overlap dedupe behavior."
    _insert_session_doc(
        cfg,
        session_id="overlap-dedupe",
        updated_at="2026-12-12T11:00:00Z",
        chunks_text=[
            "[1 | 2026-12-12T11:00:00Z | user]\nStart session\n\n" + shared_turn_2 + "\n\n" + shared_turn_3,
            shared_turn_2 + "\n\n" + shared_turn_3 + "\n\n[4 | 2026-12-12T11:00:15Z | assistant]\nDone.",
        ],
    )
    flattened = _flatten_session_turns(
        [
            {"raw_text": "[1 | 2026-12-12T11:00:00Z | user]\nStart\n\n" + shared_turn_2 + "\n\n" + shared_turn_3},
            {"raw_text": shared_turn_2 + "\n\n" + shared_turn_3 + "\n\n[4 | 2026-12-12T11:00:15Z | assistant]\nDone."},
        ]
    )
    assert [t[0] for t in flattened] == [1, 2, 3, 4]

    conn = connect_ro(cfg.db_path)
    assert conn is not None
    report = scan_candidates(conn, days=30, min_error_count=2)
    conn.close()

    error_cands = [c for c in report["candidates"] if c.kind == "error_cluster"]
    titles = [c.title for c in error_cands]
    assert any("ModuleNotFoundError" in t or "Command exited with code 1" in t for t in titles)
    # Single error in overlap-dedupe must NOT be double-counted into min_error_count=2.
    assert not any("unique overlap error" in c.body for c in error_cands)
    long_cand = next(c for c in error_cands if "rotless_missing_dep" in c.body)
    assert long_cand.count == 2
    assert long_cand.resolution_turn == 2
    assert "Rebuilding virtual environment" in long_cand.lesson

    # 3. Last-exit-code ordering and full-text (non-600-truncated) checks.
    assert not _is_assistant_resolution(
        "Step 1 succeeded: Command exited with code 0.\nStep 2 failed: Command exited with code 1.\nAll fixed?"
    )
    assert not _is_assistant_resolution(
        "Command exited with code 0.\nTraceback (most recent call last):\nValueError: crash after code 0; fixed"
    )
    assert _is_assistant_resolution(
        "Initial run failed: Command exited with code 1.\nPatched import path.\nCommand exited with code 0.\nAll tests passed."
    )
    assert not _is_assistant_resolution(
        ("Detailed analysis log without errors. " * 25) + "\nStill not fixed after retrying; Command exited with code 1."
    )
    assert _is_assistant_resolution(
        ("Detailed analysis log without errors. " * 25) + "\nPatched config loader and all tests passed."
    )


def test_trace_audit_resolution_precision_zh_interrogatives_and_inline_code() -> None:
    # Bare Chinese '通过' ("via/through") must NOT match as a resolution; outcome-specific forms MUST match.
    assert not _is_assistant_resolution("我们可以通过修改 config.toml 来排查这个连接问题。")
    assert not _is_assistant_resolution("通过检查日志定位到超时来源，下一步继续排查。")
    assert _is_assistant_resolution("已修改连接参数并运行单元测试，测试通过。")
    assert _is_assistant_resolution("重新运行回归套件后验证通过。")
    assert _is_assistant_resolution("静态检查通过，配置无误。")
    assert _is_assistant_resolution("用例全部通过了，准备收尾。")

    # Interrogative user turns and bare modifier 'fixed' must NOT match user confirmation.
    assert not _is_user_resolution_confirm("Is it fixed?")
    assert not _is_user_resolution_confirm("好了吗")
    assert not _is_user_resolution_confirm("现在可以了吗？")
    assert not _is_user_resolution_confirm("Please use a fixed timeout of 30 seconds.")
    assert _is_user_resolution_confirm("It's fixed now, thanks!")
    assert _is_user_resolution_confirm("That fixed it cleanly.")
    assert _is_user_resolution_confirm("可以了，问题解决了")

    # _format_inline_code must pick a fence strictly longer than the longest backtick run.
    assert _format_inline_code("plain text") == "`plain text`"
    assert _format_inline_code("has `single` tick") == "``has `single` tick``"
    triple = "```python\nprint('hi')\n```"
    formatted = _format_inline_code(triple)
    assert formatted.startswith("```` ") and formatted.endswith(" ````")
    assert triple in formatted


def test_review_json_includes_redacted_similar_cards_and_fts_backfill(
    cfg: RotlessConfig,
    capsys,
) -> None:
    from datetime import datetime, timezone

    from rotless.review import mark_review_candidate
    from rotless.store import connect_ro, get_sync_meta
    from rotless.vault import add_card, archive_card

    # 1. Title-matching active card + FTS5-only content-matching active card (with synthetic secret & ZWSP) + archived card.
    secret_token = "ghp_" + "A" * 36
    title_card = add_card(
        cfg,
        "Always pin SQLite WAL busy_timeout before concurrent reads.",
        tags="global,sqlite",
        title="Recurring error: sqlite3.OperationalError: database is locked",
    )
    fts_card = add_card(
        cfg,
        (
            "When encountering sqlite3 OperationalError database is locked during bulk sync, "
            f"use retry loop.\u200b Debug token: {secret_token}. " + ("extra detail " * 50)
        ),
        tags="global,sqlite",
        title="Concurrent Index Retry Policy",
        allow_redacted=True,
        force=True,
    )
    archived_card = add_card(
        cfg,
        "Old archived note about sqlite3.OperationalError database is locked.",
        tags="global,sqlite",
        title="Obsolete SQLite Lock Note",
        force=True,
    )
    archive_card(cfg, archived_card["id"])

    # 2. Seed a session with repeated error cluster.
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    _insert_session_doc(
        cfg,
        session_id="sim-01",
        updated_at=now_iso,
        chunks_text=[
            f"[1 | {now_iso} | assistant]\nsqlite3.OperationalError: database is locked\nCommand exited with code 1\n\n"
            f"[2 | {now_iso} | assistant]\nsqlite3.OperationalError: database is locked\nCommand exited with code 1\n\n"
            f"[3 | {now_iso} | assistant]\nIncreased busy_timeout and tests passed."
        ],
    )

    assert run_review(cfg, days=30, limit=5, no_sync=True, as_json=True) == 0
    payload = json.loads(capsys.readouterr().out)
    assert "untrusted" in payload["trust_notice"].lower()
    assert payload["pending_count"] >= 1

    item = next(
        (it for it in payload["items"] if "sqlite3.OperationalError" in it["title"]),
        payload["items"][0],
    )
    similar = item["similar_cards"]
    assert len(similar) >= 2
    by_id = {s["doc_id"]: s for s in similar}
    assert title_card["id"] in by_id
    assert fts_card["id"] in by_id
    assert archived_card["id"] not in by_id
    assert by_id[fts_card["id"]]["reason"] == "content overlap"
    for card_info in similar:
        assert card_info["origin"] == "global"
        assert card_info["card_id"]
        preview = card_info["body_preview"]
        assert len(preview) <= 400
        assert secret_token not in preview
        assert "\u200b" not in preview

    # sync_meta records last_review_at & pending_review_count, and marking decrements pending_review_count.
    conn_ro = connect_ro(cfg.db_path)
    assert conn_ro is not None
    assert get_sync_meta(conn_ro, "last_review_at")
    before_pending = int(get_sync_meta(conn_ro, "pending_review_count") or "0")
    conn_ro.close()
    assert before_pending == payload["pending_count"]

    mark_review_candidate(cfg, item["candidate_hash"], "ignored")
    conn_ro2 = connect_ro(cfg.db_path)
    assert conn_ro2 is not None
    after_pending = int(get_sync_meta(conn_ro2, "pending_review_count") or "0")
    conn_ro2.close()
    assert after_pending == max(0, before_pending - 1)


def test_review_interactive_supersede_supports_preview_command(
    cfg: RotlessConfig,
    capsys,
) -> None:
    from datetime import datetime, timezone

    from rotless.vault import add_card

    old = add_card(
        cfg,
        "Legacy instruction for handling uv lock timeouts in CI.",
        tags="global,ci",
        title="Recurring error: TimeoutError: uv lock timeout",
    )
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    _insert_session_doc(
        cfg,
        session_id="sup-prev",
        updated_at=now_iso,
        chunks_text=[
            f"[1 | {now_iso} | assistant]\nTimeoutError: uv lock timeout\n\n"
            f"[2 | {now_iso} | assistant]\nTimeoutError: uv lock timeout\n\n"
            f"[3 | {now_iso} | assistant]\nAdded --offline flag and tests passed."
        ],
    )

    answers = iter(["s", "v 1", "1"])
    assert run_review(cfg, days=30, limit=5, no_sync=True, prompt_fn=lambda _: next(answers)) == 0
    out = capsys.readouterr().out
    assert "Preview [1]" in out
    assert "Legacy instruction for handling uv lock timeouts in CI." in out
    assert f"Superseded {old['id']} ->" in out
