"""SQLite schema definition and FTS5 delete trigger."""

from __future__ import annotations

import sqlite3

SCHEMA_VERSION = 1


def init_schema(conn: sqlite3.Connection) -> None:
    """Create all v1 tables, indexes, FTS5 virtual table, and delete trigger."""
    conn.executescript(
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
            verified_at TEXT NOT NULL DEFAULT ''
        );

        CREATE INDEX IF NOT EXISTS idx_documents_scope_status_proj
            ON documents(scope, status, project_root);
        CREATE INDEX IF NOT EXISTS idx_documents_repo_key
            ON documents(repo_key);
        CREATE INDEX IF NOT EXISTS idx_documents_card_id
            ON documents(card_id);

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
        );

        CREATE INDEX IF NOT EXISTS idx_chunks_doc ON chunks(doc_id);
        CREATE INDEX IF NOT EXISTS idx_chunks_scope ON chunks(scope);

        CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(
            fts_text,
            tags,
            title,
            tokenize='unicode61'
        );

        CREATE TRIGGER IF NOT EXISTS trg_chunks_after_delete
        AFTER DELETE ON chunks
        BEGIN
            DELETE FROM chunks_fts WHERE rowid = OLD.chunk_id;
        END;

        CREATE TABLE IF NOT EXISTS registered_projects (
            project_root TEXT PRIMARY KEY,
            repo_key TEXT NOT NULL,
            repo_name TEXT NOT NULL,
            trusted_at TEXT,
            last_seen_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS review_state (
            candidate_hash TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            action TEXT NOT NULL,
            decided_at TEXT NOT NULL,
            expires_at TEXT NOT NULL DEFAULT '',
            target_doc_id TEXT NOT NULL DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS sync_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        """
    )
