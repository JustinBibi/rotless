"""State persistence for trusted projects, review decisions, and sync metadata."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def trust_project(
    conn: sqlite3.Connection,
    project_root: Path,
    repo_key: str,
    repo_name: str,
) -> str:
    """Record explicit user trust for a repository's .rotless/memories overlay."""
    now = _now_iso()
    root_str = str(project_root.resolve())
    conn.execute(
        """
        INSERT INTO registered_projects(project_root, repo_key, repo_name, trusted_at, last_seen_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(project_root) DO UPDATE SET
            repo_key=excluded.repo_key,
            repo_name=excluded.repo_name,
            trusted_at=COALESCE(registered_projects.trusted_at, excluded.trusted_at),
            last_seen_at=excluded.last_seen_at
        """,
        (root_str, repo_key, repo_name, now, now),
    )
    return now


def untrust_project(conn: sqlite3.Connection, project_root: Path) -> bool:
    """Revoke trust for a repository and purge its indexed project-origin documents."""
    root_str = str(project_root.resolve())
    cur = conn.execute(
        "UPDATE registered_projects SET trusted_at = NULL WHERE project_root = ?",
        (root_str,),
    )
    conn.execute(
        "DELETE FROM documents WHERE origin = 'project' AND project_root = ?",
        (root_str,),
    )
    return cur.rowcount > 0


def is_project_trusted(conn: sqlite3.Connection | None, project_root: Path) -> bool:
    """Return True only if project_root has a non-empty trusted_at timestamp."""
    if conn is None:
        return False
    root_str = str(project_root.resolve())
    row = conn.execute(
        "SELECT trusted_at FROM registered_projects WHERE project_root = ?",
        (root_str,),
    ).fetchone()
    return bool(row and row["trusted_at"])


def list_registered_projects(conn: sqlite3.Connection, trusted_only: bool = True) -> list[dict[str, Any]]:
    """Return registered repositories with trust metadata."""
    if trusted_only:
        rows = conn.execute(
            "SELECT * FROM registered_projects WHERE trusted_at IS NOT NULL AND trusted_at != '' "
            "ORDER BY last_seen_at DESC"
        ).fetchall()
    else:
        rows = conn.execute("SELECT * FROM registered_projects ORDER BY last_seen_at DESC").fetchall()
    return [dict(r) for r in rows]


def remove_registered_project(conn: sqlite3.Connection, project_root: str) -> None:
    """Delete a missing repository registration and its project documents."""
    conn.execute("DELETE FROM documents WHERE origin = 'project' AND project_root = ?", (project_root,))
    conn.execute("DELETE FROM registered_projects WHERE project_root = ?", (project_root,))


def get_review_decision(conn: sqlite3.Connection, candidate_hash: str) -> sqlite3.Row | None:
    """Look up a previously recorded decision for a review candidate hash."""
    return conn.execute(
        "SELECT * FROM review_state WHERE candidate_hash = ?",
        (candidate_hash,),
    ).fetchone()


def set_review_decision(
    conn: sqlite3.Connection,
    candidate_hash: str,
    kind: str,
    action: str,
    target_doc_id: str = "",
    expires_at: str = "",
) -> None:
    """Persist an approval, supersede, ignore, or snooze decision in review_state."""
    conn.execute(
        """
        INSERT INTO review_state(candidate_hash, kind, action, decided_at, expires_at, target_doc_id)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(candidate_hash) DO UPDATE SET
            kind=excluded.kind,
            action=excluded.action,
            decided_at=excluded.decided_at,
            expires_at=excluded.expires_at,
            target_doc_id=excluded.target_doc_id
        """,
        (candidate_hash, kind, action, _now_iso(), expires_at, target_doc_id),
    )


def get_sync_meta(conn: sqlite3.Connection, key: str) -> str | None:
    """Read a metadata string value from sync_meta."""
    row = conn.execute("SELECT value FROM sync_meta WHERE key = ?", (key,)).fetchone()
    return str(row["value"]) if row else None


def set_sync_meta(conn: sqlite3.Connection, key: str, value: str) -> None:
    """Write or update a metadata string value in sync_meta."""
    conn.execute(
        "INSERT INTO sync_meta(key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, value),
    )
