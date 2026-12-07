"""SQLite store package exposing read/write connections, FTS5 search, and trust/review state."""

from .conn import connect_ro, connect_rw
from .schema import SCHEMA_VERSION, get_document_columns, init_schema, migrate_schema
from .search import (
    DEMOTED_STATUSES,
    DEMOTED_WEIGHT,
    delete_document,
    expand_doc_context,
    find_similar_memories,
    get_existing_doc_hashes,
    get_existing_doc_paths,
    resolve_document,
    search_by_tags,
    search_fts,
    upsert_document,
)
from .state import (
    get_review_decision,
    get_sync_meta,
    is_project_trusted,
    list_registered_projects,
    remove_registered_project,
    set_review_decision,
    set_sync_meta,
    trust_project,
    untrust_project,
)

__all__ = [
    "DEMOTED_STATUSES",
    "DEMOTED_WEIGHT",
    "SCHEMA_VERSION",
    "connect_ro",
    "connect_rw",
    "delete_document",
    "expand_doc_context",
    "find_similar_memories",
    "get_document_columns",
    "get_existing_doc_hashes",
    "get_existing_doc_paths",
    "get_review_decision",
    "get_sync_meta",
    "init_schema",
    "is_project_trusted",
    "list_registered_projects",
    "migrate_schema",
    "remove_registered_project",
    "resolve_document",
    "search_by_tags",
    "search_fts",
    "set_review_decision",
    "set_sync_meta",
    "trust_project",
    "untrust_project",
    "upsert_document",
]
