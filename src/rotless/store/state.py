"""State persistence for trusted projects, review decisions, card efficacy, and sync metadata."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

VALID_VERDICTS = frozenset({"helped", "no_effect", "hurt"})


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
    existed = conn.execute(
        "SELECT 1 FROM review_state WHERE candidate_hash = ?",
        (candidate_hash,),
    ).fetchone()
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
    if existed is None:
        raw_pending = get_sync_meta(conn, "pending_review_count")
        if raw_pending is not None:
            try:
                cur_pending = int(raw_pending)
                if cur_pending > 0:
                    set_sync_meta(conn, "pending_review_count", str(cur_pending - 1))
            except ValueError:
                pass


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


def has_efficacy_table(conn: sqlite3.Connection | None) -> bool:
    """Return True if the Schema v5 card_efficacy table exists on this connection."""
    if conn is None:
        return False
    try:
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'card_efficacy'"
        ).fetchone()
        return row is not None
    except sqlite3.Error:
        return False


def _row_to_efficacy_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "card_id": str(row["card_id"]),
        "injections": int(row["injections"]),
        "last_injected_at": str(row["last_injected_at"] or ""),
        "helped": int(row["helped"]),
        "no_effect": int(row["no_effect"]),
        "hurt": int(row["hurt"]),
        "last_verdict": str(row["last_verdict"] or ""),
        "last_verdict_at": str(row["last_verdict_at"] or ""),
    }


def record_sync_meta_best_effort(
    db_path: Path,
    key: str,
    value: str,
    *,
    busy_timeout_ms: int = 20,
) -> bool:
    """Best-effort non-blocking WAL write updating a single sync_meta key."""
    clean_key = (key or "").strip()
    if (
        not clean_key
        or any(p.is_symlink() for p in (db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")))
        or not db_path.is_file()
    ):
        return False
    timeout_sec = max(0.005, busy_timeout_ms / 1000.0)
    uri = f"file:{quote(str(db_path), safe='/:')}?mode=rw"
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=timeout_sec, isolation_level=None)
        conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute("BEGIN IMMEDIATE")
        try:
            set_sync_meta(conn, clean_key, value)
            conn.execute("COMMIT")
            return True
        except sqlite3.Error:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            return False
    except (sqlite3.Error, OSError):
        return False
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass


def record_warmup_injections(
    db_path: Path,
    card_ids: list[str],
    now_iso: str,
    *,
    busy_timeout_ms: int = 20,
) -> bool:
    """Best-effort non-blocking WAL write incrementing warmup injection counts for selected cards."""
    unique_ids = list(dict.fromkeys(cid.strip() for cid in card_ids if cid and cid.strip()))
    if (
        not unique_ids
        or any(p.is_symlink() for p in (db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")))
        or not db_path.is_file()
    ):
        return False
    timeout_sec = max(0.005, busy_timeout_ms / 1000.0)
    uri = f"file:{quote(str(db_path), safe='/:')}?mode=rw"
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=timeout_sec, isolation_level=None)
        conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
        conn.execute("PRAGMA synchronous = NORMAL")
        if not has_efficacy_table(conn):
            return False
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.executemany(
                """
                INSERT INTO card_efficacy(card_id, injections, last_injected_at)
                VALUES (?, 1, ?)
                ON CONFLICT(card_id) DO UPDATE SET
                    injections = card_efficacy.injections + 1,
                    last_injected_at = excluded.last_injected_at
                """,
                [(cid, now_iso) for cid in unique_ids],
            )
            conn.execute("COMMIT")
            return True
        except sqlite3.Error:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            return False
    except (sqlite3.Error, OSError):
        return False
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass


_VERDICT_UPSERT_SQL: dict[str, str] = {
    "helped": """
        INSERT INTO card_efficacy(card_id, helped, last_verdict, last_verdict_at)
        VALUES (?, 1, 'helped', ?)
        ON CONFLICT(card_id) DO UPDATE SET
            helped = card_efficacy.helped + 1,
            last_verdict = 'helped',
            last_verdict_at = excluded.last_verdict_at
    """,
    "no_effect": """
        INSERT INTO card_efficacy(card_id, no_effect, last_verdict, last_verdict_at)
        VALUES (?, 1, 'no_effect', ?)
        ON CONFLICT(card_id) DO UPDATE SET
            no_effect = card_efficacy.no_effect + 1,
            last_verdict = 'no_effect',
            last_verdict_at = excluded.last_verdict_at
    """,
    "hurt": """
        INSERT INTO card_efficacy(card_id, hurt, last_verdict, last_verdict_at)
        VALUES (?, 1, 'hurt', ?)
        ON CONFLICT(card_id) DO UPDATE SET
            hurt = card_efficacy.hurt + 1,
            last_verdict = 'hurt',
            last_verdict_at = excluded.last_verdict_at
    """,
}


def record_card_verdict(
    conn: sqlite3.Connection,
    card_id: str,
    verdict: str,
    now_iso: str,
) -> dict[str, Any]:
    """Increment helped/no_effect/hurt counter for card_id and return updated efficacy stats."""
    clean_id = (card_id or "").strip()
    if not clean_id:
        raise ValueError("card_id cannot be empty.")
    clean_verdict = (verdict or "").strip().lower()
    if clean_verdict not in VALID_VERDICTS:
        raise ValueError(f"Invalid verdict '{verdict}'; expected one of: helped, no_effect, hurt.")
    conn.execute(_VERDICT_UPSERT_SQL[clean_verdict], (clean_id, now_iso))
    row = conn.execute("SELECT * FROM card_efficacy WHERE card_id = ?", (clean_id,)).fetchone()
    if row is None:
        return {
            "card_id": clean_id,
            "injections": 0,
            "last_injected_at": "",
            "helped": 1 if clean_verdict == "helped" else 0,
            "no_effect": 1 if clean_verdict == "no_effect" else 0,
            "hurt": 1 if clean_verdict == "hurt" else 0,
            "last_verdict": clean_verdict,
            "last_verdict_at": now_iso,
        }
    return _row_to_efficacy_dict(row)


def get_efficacy_map(conn: sqlite3.Connection | None) -> dict[str, dict[str, Any]]:
    """Return mapping of card_id -> efficacy stats, cleanly returning {} on v1-v4 DBs."""
    if not has_efficacy_table(conn) or conn is None:
        return {}
    try:
        rows = conn.execute("SELECT * FROM card_efficacy").fetchall()
    except sqlite3.Error:
        return {}
    return {str(row["card_id"]): _row_to_efficacy_dict(row) for row in rows}
