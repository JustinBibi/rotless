"""Tests for 7-agent read-only session parsing, fault isolation, and handoff rendering."""

from __future__ import annotations

import json
from pathlib import Path

from rotless.handoff import render_session_markdown, run_handoff_show
from rotless.sessions import ALL_SOURCES, dispatch_find, dispatch_list, dispatch_load, dispatch_search


def test_all_seven_agents_list_search_find_load(fake_agent_home: Path) -> None:
    items = dispatch_list("all", limit=50, home=fake_agent_home)
    found_sources = {item.source for item in items}
    assert found_sources == set(ALL_SOURCES)

    hits = dispatch_search("all", "opencode", limit=10, home=fake_agent_home)
    assert any(h.source == "opencode" for h in hits)

    cands = dispatch_find("claude-code", "claude-sess-001", home=fake_agent_home)
    assert len(cands) == 1
    turns = dispatch_load(cands[0])
    assert len(turns) >= 3

    md = render_session_markdown(cands[0], turns, mode="auto")
    assert "### Session Metadata" in md
    assert "claude-sess-001" in md


def test_fault_isolation_when_one_agent_db_corrupt(fake_agent_home: Path) -> None:
    # Corrupt Hermes SQLite database; other 6 agents must still work cleanly.
    (fake_agent_home / ".hermes" / "state.db").write_text("not a sqlite file", encoding="utf-8")
    warnings: list[str] = []
    items = dispatch_list("all", limit=50, home=fake_agent_home, warn=warnings.append)
    found_sources = {item.source for item in items}
    assert "claude-code" in found_sources
    assert "codex" in found_sources
    assert "hermes" not in found_sources


def test_handoff_show_redacts_secrets_by_default(
    fake_agent_home: Path,
    monkeypatch,
    capsys,
) -> None:
    monkeypatch.setenv("HOME", str(fake_agent_home))
    # Inject a fake API key into codex transcript.
    codex_file = fake_agent_home / ".codex" / "sessions" / "2026" / "codex-sess-001.jsonl"
    codex_file.write_text(
        codex_file.read_text(encoding="utf-8")
        + json.dumps(
            {
                "type": "response_item",
                "timestamp": "2026-12-05T11:01:00Z",
                "payload": {
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "text", "text": "OPENAI_API_KEY=sk-proj-secretvalue1234567890"}],
                },
            }
        )
        + "\n",
        encoding="utf-8",
    )

    rc = run_handoff_show("codex-sess-001", source="codex", home=fake_agent_home)
    assert rc == 0
    out = capsys.readouterr().out
    assert "sk-proj-secretvalue" not in out
    assert "[REDACTED]" in out
