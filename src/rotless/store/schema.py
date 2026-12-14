"""SQLite schema definition and FTS5 delete trigger."""

from __future__ import annotations

import sqlite3

SCHEMA_VERSION = 5


def get_document_columns(conn: sqlite3.Connection) -> set[str]:
    """Return existing column names on the documents table."""
    rows = conn.execute("PRAGMA table_info(documents)").fetchall()
    return {str(row["name"]) if isinstance(row, sqlite3.Row) else str(row[1]) for row in rows}


_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS documents (
        doc_id TEXT PRIMARY KEY,
        card_id TEXT NOT NULL DEFAULT '',
        scope TEXT NOT NULL,
        origin TEXT NOT NULL DEFAULT 'global',
        project_root TEXT NOT NULL DEFAULT '',
        repo_key TEXT NOT NULL DEFAULT '',
        source TEXT NOT NULL,
        title TEXT NOT NULL,
        path TEXT NOT NULL,
        tags TEXT NOT NULL,
        source_session TEXT NOT NULL,
        source_ref TEXT NOT NULL,
        mtime REAL NOT NULL,
        content_hash TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'stable',
        superseded_by TEXT NOT NULL DEFAULT '',
        stale_after TEXT NOT NULL DEFAULT '',
        verified_at TEXT NOT NULL DEFAULT '',
        anchors TEXT NOT NULL DEFAULT '[]',
        priority TEXT NOT NULL DEFAULT 'normal',
        aliases TEXT NOT NULL DEFAULT '[]'
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_documents_scope_status_proj ON documents(scope, status, project_root)",
    "CREATE INDEX IF NOT EXISTS idx_documents_repo_key ON documents(repo_key)",
    "CREATE INDEX IF NOT EXISTS idx_documents_card_id ON documents(card_id)",
    """
    CREATE TABLE IF NOT EXISTS chunks (
        chunk_id INTEGER PRIMARY KEY AUTOINCREMENT,
        doc_id TEXT NOT NULL,
        scope TEXT NOT NULL,
        chunk_idx INTEGER NOT NULL,
        turn_start INTEGER,
        turn_end INTEGER,
        timestamp TEXT NOT NULL,
        raw_text TEXT NOT NULL,
        text_hash TEXT NOT NULL,
        FOREIGN KEY(doc_id) REFERENCES documents(doc_id) ON DELETE CASCADE
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_chunks_doc ON chunks(doc_id)",
    "CREATE INDEX IF NOT EXISTS idx_chunks_scope ON chunks(scope)",
    "CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(fts_text, tags, title, tokenize='unicode61')",
    """
    CREATE TRIGGER IF NOT EXISTS trg_chunks_after_delete
    AFTER DELETE ON chunks
    BEGIN
        DELETE FROM chunks_fts WHERE rowid = OLD.chunk_id;
    END
    """,
    """
    CREATE TABLE IF NOT EXISTS registered_projects (
        project_root TEXT PRIMARY KEY,
        repo_key TEXT NOT NULL,
        repo_name TEXT NOT NULL,
        trusted_at TEXT,
        last_seen_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS review_state (
        candidate_hash TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        action TEXT NOT NULL,
        decided_at TEXT NOT NULL,
        expires_at TEXT NOT NULL DEFAULT '',
        target_doc_id TEXT NOT NULL DEFAULT ''
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS sync_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS chunk_embeddings (
        chunk_id INTEGER NOT NULL,
        model TEXT NOT NULL,
        text_hash TEXT NOT NULL,
        dims INTEGER NOT NULL,
        vector BLOB NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (chunk_id, model),
        FOREIGN KEY(chunk_id) REFERENCES chunks(chunk_id) ON DELETE CASCADE
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_chunk_embeddings_model_hash ON chunk_embeddings(model, text_hash)",
    """
    CREATE TABLE IF NOT EXISTS card_efficacy (
        card_id TEXT PRIMARY KEY,
        injections INTEGER NOT NULL DEFAULT 0,
        last_injected_at TEXT NOT NULL DEFAULT '',
        helped INTEGER NOT NULL DEFAULT 0,
        no_effect INTEGER NOT NULL DEFAULT 0,
        hurt INTEGER NOT NULL DEFAULT 0,
        last_verdict TEXT NOT NULL DEFAULT '',
        last_verdict_at TEXT NOT NULL DEFAULT ''
    )
    """,
)


def init_schema(conn: sqlite3.Connection) -> None:
    """Create all v5 tables, indexes, FTS5 virtual table, and delete trigger within the active transaction."""
    for stmt in _SCHEMA_STATEMENTS:
        conn.execute(stmt)


def migrate_schema(conn: sqlite3.Connection, from_version: int) -> None:
    """Ensure schema exists and migrate older databases up to SCHEMA_VERSION."""
    init_schema(conn)
    if from_version < 2:
        cols = get_document_columns(conn)
        if "anchors" not in cols:
            conn.execute("ALTER TABLE documents ADD COLUMN anchors TEXT NOT NULL DEFAULT '[]'")
        if "priority" not in cols:
            conn.execute("ALTER TABLE documents ADD COLUMN priority TEXT NOT NULL DEFAULT 'normal'")
    if from_version < 3:
        cols = get_document_columns(conn)
        if "aliases" not in cols:
            conn.execute("ALTER TABLE documents ADD COLUMN aliases TEXT NOT NULL DEFAULT '[]'")
    if 0 < from_version < SCHEMA_VERSION:
        # Record pre-upgrade schema version, preserving any lower un-reindexed version from prior upgrades.
        conn.execute(
            "INSERT INTO sync_meta(key, value) VALUES ('indexed_schema_version', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = CASE "
            "WHEN CAST(sync_meta.value AS INTEGER) > 0 "
            "AND CAST(sync_meta.value AS INTEGER) < CAST(excluded.value AS INTEGER) "
            "THEN sync_meta.value ELSE excluded.value END",
            (str(from_version),),
        )
