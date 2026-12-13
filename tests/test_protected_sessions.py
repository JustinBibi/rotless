"""Tests for Session GC Whitelist Interop (rotless ls --protected-sessions)."""

from __future__ import annotations

import json
from pathlib import Path

from rotless.cli import main
from rotless.config import RotlessConfig
from rotless.fs_atomic import sha256_text
from rotless.sources import collect_protected_sessions_detail, collect_protected_source_sessions
from rotless.store import connect_rw, trust_project


def _write_card(directory: Path, filename: str, *, card_id: str, status: str = "stable", source_session: str = "") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / filename
    lines = [
        "---",
        f'id: "{card_id}"',
        f'title: "Card {card_id}"',
        f'status: "{status}"',
    ]
    if source_session:
        lines.append(f'source_session: "{source_session}"')
    lines.extend(["---", "", f"Body for {card_id}."])
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_protected_sessions_disk_direct_without_sqlite(cfg: RotlessConfig, capsys) -> None:
    _write_card(cfg.memories_dir, "c1.md", card_id="card-1", source_session="claude-code:sess-aaa")
    _write_card(cfg.memories_dir, "c2.md", card_id="card-2", source_session="claude-code:sess-aaa")
    _write_card(cfg.memories_dir, "c3.md", card_id="card-3", source_session="raw-unprefixed-id")
    _write_card(cfg.memories_dir, "c4.md", card_id="card-4", status="archived", source_session="codex:sess-old")
    _write_card(cfg.memories_dir, "c5.md", card_id="card-5", status="superseded", source_session="hermes:sess-sup")

    # Symlinked card must be ignored.
    outside = cfg.data_dir / "outside.md"
    outside.write_text('---\nid: "sym"\nsource_session: "evil:sess-sym"\n---\n\nx\n', encoding="utf-8")
    (cfg.memories_dir / "sym.md").symlink_to(outside)

    assert not cfg.db_path.exists()

    rc = main(["--home", str(cfg.data_dir), "ls", "--protected-sessions"])
    assert rc == 0
    out_lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert out_lines == ["claude-code:sess-aaa", "raw-unprefixed-id"]

    rc_json = main(["--home", str(cfg.data_dir), "ls", "--protected-sessions", "--json"])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["include_archived"] is False
    assert payload["count"] == 2
    assert payload["protected_sessions"] == [
        {
            "source_session": "claude-code:sess-aaa",
            "source": "claude-code",
            "session_id": "sess-aaa",
            "card_ids": ["card-1", "card-2"],
            "origins": ["global"],
        },
        {
            "source_session": "raw-unprefixed-id",
            "source": "",
            "session_id": "raw-unprefixed-id",
            "card_ids": ["card-3"],
            "origins": ["global"],
        },
    ]


def test_protected_sessions_include_archived_and_trusted_projects(
    cfg: RotlessConfig,
    tmp_path: Path,
    capsys,
) -> None:
    _write_card(cfg.memories_dir, "g1.md", card_id="g-1", status="deprecated", source_session="codex:shared-1")

    trusted_repo = tmp_path / "trusted-repo"
    (trusted_repo / ".git").mkdir(parents=True)
    _write_card(
        trusted_repo / ".rotless" / "memories",
        "p1.md",
        card_id="p-1",
        status="stable",
        source_session="codex:shared-1",
    )
    _write_card(
        trusted_repo / ".rotless" / "memories",
        "p2.md",
        card_id="p-2",
        status="archived",
        source_session="antigravity:agy-9",
    )

    untrusted_repo = tmp_path / "untrusted-repo"
    (untrusted_repo / ".git").mkdir(parents=True)
    _write_card(
        untrusted_repo / ".rotless" / "memories",
        "u1.md",
        card_id="u-1",
        status="stable",
        source_session="evil:should-not-appear",
    )

    # Trust repo in DB without syncing its cards into documents table.
    conn = connect_rw(cfg.db_path)
    trust_project(conn, trusted_repo, sha256_text(str(trusted_repo))[:8], "trusted-repo")
    conn.commit()
    conn.close()

    # Active only: picks up p-1 from disk even though documents table is empty.
    rc = main(["--home", str(cfg.data_dir), "ls", "--protected-sessions", "--json"])
    assert rc == 0
    active = json.loads(capsys.readouterr().out)
    assert active["count"] == 1
    assert active["protected_sessions"] == [
        {
            "source_session": "codex:shared-1",
            "source": "codex",
            "session_id": "shared-1",
            "card_ids": ["p-1"],
            "origins": ["project"],
        }
    ]

    # With --include-archived: merges global g-1 and project p-1/p-2.
    rc2 = main(["--home", str(cfg.data_dir), "ls", "--protected-sessions", "--include-archived", "--json"])
    assert rc2 == 0
    all_res = json.loads(capsys.readouterr().out)
    assert all_res["include_archived"] is True
    assert all_res["count"] == 2
    assert all_res["protected_sessions"] == [
        {
            "source_session": "antigravity:agy-9",
            "source": "antigravity",
            "session_id": "agy-9",
            "card_ids": ["p-2"],
            "origins": ["project"],
        },
        {
            "source_session": "codex:shared-1",
            "source": "codex",
            "session_id": "shared-1",
            "card_ids": ["g-1", "p-1"],
            "origins": ["global", "project"],
        },
    ]

    # Backward-compatible helper includes archived cards as well.
    trusted_list = [{"project_root": str(trusted_repo)}]
    legacy_set = collect_protected_source_sessions(cfg, trusted_list)
    assert legacy_set == {"codex:shared-1", "shared-1", "antigravity:agy-9", "agy-9"}
    detail = collect_protected_sessions_detail(cfg, trusted_list, include_archived=False)
    assert len(detail) == 1


def test_include_archived_without_protected_sessions_exits_2(cfg: RotlessConfig, capsys) -> None:
    rc = main(["--home", str(cfg.data_dir), "ls", "--include-archived"])
    assert rc == 2
    assert "--include-archived requires --protected-sessions" in capsys.readouterr().err
