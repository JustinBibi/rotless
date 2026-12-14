"""Strict read-only and read-write SQLite connection factories."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from urllib.parse import quote

from ..config import ensure_private_dir, ensure_private_file
from .schema import SCHEMA_VERSION, migrate_schema


def _restrict_wal_files(db_path: Path) -> None:
    """Ensure SQLite sidecar files (-wal, -shm) keep 0600 permissions if present."""
    ensure_private_file(db_path)
    ensure_private_file(Path(f"{db_path}-wal"))
    ensure_private_file(Path(f"{db_path}-shm"))


def connect_ro(db_path: Path, busy_timeout_ms: int = 50) -> sqlite3.Connection | None:
    """Open SQLite in strict read-only URI mode with zero WAL switching or DDL."""
    if db_path.is_symlink() or not db_path.is_file():
        return None
    uri = f"file:{quote(str(db_path), safe='/:')}?mode=ro"
    timeout_sec = max(0.01, busy_timeout_ms / 1000.0)
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=timeout_sec)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON")
        conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
        return conn
    except sqlite3.Error:
        return None


def connect_rw(db_path: Path, busy_timeout_ms: int = 5000) -> sqlite3.Connection:
    """Open SQLite in WAL mode, pre-creating with 0600 and migrating via PRAGMA user_version."""
    for candidate in (db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")):
        if candidate.is_symlink():
            raise OSError(f"Refusing symlink database file: {candidate}")
    ensure_private_dir(db_path.parent)
    if not db_path.exists():
        fd = os.open(str(db_path), os.O_CREAT | os.O_RDWR, 0o600)
        os.close(fd)
    ensure_private_file(db_path)

    conn = sqlite3.connect(str(db_path), timeout=max(0.1, busy_timeout_ms / 1000.0))
    conn.row_factory = sqlite3.Row
    conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA synchronous = NORMAL")

    cur_ver = int(conn.execute("PRAGMA user_version").fetchone()[0])
    if cur_ver < SCHEMA_VERSION:
        conn.execute("BEGIN IMMEDIATE")
        try:
            again_ver = int(conn.execute("PRAGMA user_version").fetchone()[0])
            if again_ver < SCHEMA_VERSION:
                migrate_schema(conn, again_ver)
                conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            conn.commit()
        except Exception:
            conn.rollback()
            conn.close()
            raise

    _restrict_wal_files(db_path)
    return conn
