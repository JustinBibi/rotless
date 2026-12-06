"""Shared pytest fixtures for isolated rotless vaults, git worktrees, and mock 7-agent sessions."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from rotless.config import RotlessConfig, load_config


@pytest.fixture
def rotless_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Create an isolated ROTLESS_HOME directory."""
    home = tmp_path / "rotless_home"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("ROTLESS_HOME", str(home))
    return home


@pytest.fixture
def cfg(rotless_home: Path) -> RotlessConfig:
    """Load an isolated RotlessConfig bound to rotless_home."""
    return load_config(rotless_home)


@pytest.fixture
def fake_git_repo(tmp_path: Path) -> Path:
    """Create a minimal git repo layout without spawning git."""
    repo = tmp_path / "sample-repo"
    (repo / ".git").mkdir(parents=True)
    return repo


@pytest.fixture
def fake_agent_home(tmp_path: Path) -> Path:
    """Populate a mock user home containing sessions for all 7 supported coding agents."""
    home = tmp_path / "mock_home"
    home.mkdir()

    # 1. Claude Code JSONL
    claude_dir = home / ".claude" / "projects" / "demo-proj"
    claude_dir.mkdir(parents=True)
    claude_lines = [
        {
            "type": "user",
            "sessionId": "claude-sess-001",
            "cwd": "/work/demo",
            "timestamp": "2026-12-05T10:00:00Z",
            "message": {"content": "Fix sqlite busy timeout error"},
        },
        {
            "type": "assistant",
            "timestamp": "2026-12-05T10:00:05Z",
            "message": {
                "content": [
                    {"type": "text", "text": "Command exited with code 1\nsqlite3.OperationalError: database is locked"},
                    {"type": "tool_use", "name": "run_command", "input": {"command": "pytest"}},
                ]
            },
        },
        {
            "type": "user",
            "timestamp": "2026-12-05T10:00:10Z",
            "message": {"content": "No, don't use WAL pragma inside connect_ro"},
        },
        {
            "type": "assistant",
            "timestamp": "2026-12-05T10:00:15Z",
            "message": {"content": "Command exited with code 1\nsqlite3.OperationalError: database is locked"},
        },
    ]
    (claude_dir / "claude-sess-001.jsonl").write_text(
        "\n".join(json.dumps(x) for x in claude_lines) + "\n", encoding="utf-8"
    )

    # 2. Codex JSONL
    codex_dir = home / ".codex" / "sessions" / "2026"
    codex_dir.mkdir(parents=True)
    codex_lines = [
        {"type": "session_meta", "payload": {"id": "codex-sess-001", "cwd": "/work/codex-app"}},
        {
            "type": "response_item",
            "timestamp": "2026-12-05T11:00:00Z",
            "payload": {"type": "message", "role": "user", "content": [{"type": "text", "text": "不要直接修改主分支，先建分支"}]},
        },
        {
            "type": "response_item",
            "timestamp": "2026-12-05T11:00:02Z",
            "payload": {"type": "message", "role": "assistant", "content": [{"type": "text", "text": "Creating feature branch."}]},
        },
    ]
    (codex_dir / "codex-sess-001.jsonl").write_text(
        "\n".join(json.dumps(x) for x in codex_lines) + "\n", encoding="utf-8"
    )

    # 3 & 4. Antigravity + Antigravity CLI
    for sub, sid in (("antigravity", "agy-sess-001"), ("antigravity-cli", "agycli-sess-001")):
        root = home / ".gemini" / sub
        log_dir = root / "brain" / sid / ".system_generated" / "logs"
        log_dir.mkdir(parents=True)
        (log_dir / "transcript.jsonl").write_text(
            "\n".join(
                [
                    json.dumps({"type": "USER_INPUT", "created_at": "2026-12-05T09:00:00Z", "content": f"Session {sid}"}),
                    json.dumps({"type": "PLANNER_RESPONSE", "created_at": "2026-12-05T09:00:05Z", "content": "Done."}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        conn = sqlite3.connect(str(root / "conversation_summaries.db"))
        conn.execute(
            "CREATE TABLE conversation_summaries "
            "(conversation_id TEXT, title TEXT, last_modified_time TEXT, workspace_uris TEXT, step_count INT)"
        )
        conn.execute(
            "INSERT INTO conversation_summaries VALUES (?, ?, ?, ?, ?)",
            (sid, f"Title {sid}", "2026-12-05T09:00:05Z", '["/work/agy"]', 2),
        )
        conn.commit()
        conn.close()

    # 5. OpenClaw
    oc_dir = home / ".openclaw" / "agents" / "main" / "sessions"
    oc_dir.mkdir(parents=True)
    (oc_dir / "openclaw-001.jsonl").write_text(
        "\n".join(
            [
                json.dumps({"type": "session", "id": "openclaw-001", "cwd": "/work/oc"}),
                json.dumps({"type": "message", "timestamp": "2026-12-05T08:00:00Z", "message": {"role": "user", "content": "Hello openclaw"}}),
                json.dumps({"type": "message", "timestamp": "2026-12-05T08:00:02Z", "message": {"role": "assistant", "content": "Hi"}}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # 6. OpenCode
    opencode_dir = home / ".local" / "share" / "opencode"
    opencode_dir.mkdir(parents=True)
    oc_conn = sqlite3.connect(str(opencode_dir / "opencode.db"))
    oc_conn.execute("CREATE TABLE session (id TEXT, title TEXT, directory TEXT, time_updated INT, model TEXT)")
    oc_conn.execute("CREATE TABLE message (id TEXT, session_id TEXT, time_created INT, data TEXT)")
    oc_conn.execute("CREATE TABLE part (id TEXT, message_id TEXT, session_id TEXT, time_created INT, data TEXT)")
    oc_conn.execute("INSERT INTO session VALUES ('opencode-001', 'OpenCode session', '/work/opencode', 1764920000, 'gpt-5')")
    oc_conn.execute("INSERT INTO message VALUES ('m1', 'opencode-001', 1764920000, '{\"role\":\"user\"}')")
    oc_conn.execute("INSERT INTO part VALUES ('p1', 'm1', 'opencode-001', 1764920000, '{\"type\":\"text\",\"text\":\"Check opencode\"}')")
    oc_conn.commit()
    oc_conn.close()

    # 7. Hermes
    hermes_dir = home / ".hermes"
    hermes_dir.mkdir(parents=True)
    h_conn = sqlite3.connect(str(hermes_dir / "state.db"))
    h_conn.execute("CREATE TABLE sessions (id TEXT, title TEXT, source TEXT, model TEXT, started_at REAL, ended_at REAL, cwd TEXT, message_count INT)")
    h_conn.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, session_id TEXT, role TEXT, content TEXT, tool_name TEXT, tool_calls TEXT, timestamp REAL)")
    h_conn.execute("INSERT INTO sessions VALUES ('hermes-001', 'Hermes session', 'cli', 'hermes', 1764920000, 1764920100, '/work/hermes', 1)")
    h_conn.execute("INSERT INTO messages (session_id, role, content, timestamp) VALUES ('hermes-001', 'user', 'Run hermes check', 1764920000)")
    h_conn.commit()
    h_conn.close()

    return home
