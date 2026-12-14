"""Tests for Schema v4 chunk_embeddings, stdlib embedder/rerank, and hybrid retrieval."""

from __future__ import annotations

import io
import json
import os
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

import rotless.embedder as embedder_mod
import rotless.sync as sync_mod
from rotless.cli import main
from rotless.config import EmbeddingConfig, RerankConfig, RotlessConfig, find_unknown_config_keys, load_config, parse_retrieval_config
from rotless.doctor import run_doctor
from rotless.embedder import RetrievalBackendError, embed_texts, rerank_documents
from rotless.mcp_server import serve_stdio
from rotless.retrieval import search_hybrid
from rotless.store import (
    SCHEMA_VERSION,
    connect_ro,
    connect_rw,
    delete_document,
    has_embeddings_table,
    search_vector_candidates,
)
from rotless.sync import maybe_auto_sync, run_sync
from rotless.vault import add_card


def _write_config(cfg_path: Path, text: str) -> None:
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(text, encoding="utf-8")
    os.chmod(cfg_path, 0o600)


def _topic_vector(text: str) -> list[float]:
    """Deterministic 4-D semantic toy embedding mapping concepts across synonyms."""
    low = text.lower()
    # Dim 0: container OOM / memory exhaustion concepts
    d0 = 1.0 if any(k in low for k in ("container", "oomkilled", "memory limit", "cgroup", "heap")) else 0.05
    # Dim 1: sqlite lock / busy timeout concepts
    d1 = 1.0 if any(k in low for k in ("sqlite", "busy_timeout", "locked", "wal")) else 0.05
    # Dim 2: git / branch / rebase concepts
    d2 = 1.0 if any(k in low for k in ("git", "branch", "worktree", "rebase")) else 0.05
    # Dim 3: auth / jwt / token concepts
    d3 = 1.0 if any(k in low for k in ("auth", "jwt", "oauth", "bearer")) else 0.05
    return [d0, d1, d2, d3]


class _MockRetrievalServer:
    """Thread-safe local HTTP mock for OpenAI-compatible /v1/embeddings and /v1/rerank."""

    def __init__(self, *, fail_embeddings: bool = False, fail_rerank: bool = False) -> None:
        self.fail_embeddings = fail_embeddings
        self.fail_rerank = fail_rerank
        self.embed_calls: list[dict[str, Any]] = []
        self.rerank_calls: list[dict[str, Any]] = []
        self.auth_headers: list[str] = []
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length)
                payload = json.loads(raw.decode("utf-8"))
                parent.auth_headers.append(self.headers.get("Authorization") or "")

                if self.path.endswith("/embeddings"):
                    parent.embed_calls.append(payload)
                    if parent.fail_embeddings:
                        self.send_response(503)
                        self.end_headers()
                        self.wfile.write(b'{"error":"unavailable"}')
                        return
                    inputs = payload.get("input") or []
                    data = [
                        {"object": "embedding", "index": idx, "embedding": _topic_vector(txt)}
                        for idx, txt in enumerate(inputs)
                    ]
                    resp = json.dumps({"object": "list", "data": data, "model": payload.get("model", "")}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(resp)
                    return

                if self.path.endswith("/rerank"):
                    parent.rerank_calls.append(payload)
                    if parent.fail_rerank:
                        self.send_response(500)
                        self.end_headers()
                        self.wfile.write(b'{"error":"rerank failed"}')
                        return
                    docs = payload.get("documents") or []
                    results = []
                    for idx, doc_text in enumerate(docs):
                        score = 0.95 if "prefer_rerank_winner" in doc_text else (0.6 - idx * 0.05)
                        results.append({"index": idx, "relevance_score": score})
                    results.sort(key=lambda r: r["relevance_score"], reverse=True)
                    top_n = int(payload.get("top_n") or len(results))
                    resp = json.dumps({"results": results[:top_n]}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(resp)
                    return

                self.send_response(404)
                self.end_headers()

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1"

    def __enter__(self) -> _MockRetrievalServer:
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


def test_schema_v3_to_v4_migration_cascade_and_ro_compat(cfg: RotlessConfig) -> None:
    # Build a v3 DB lacking chunk_embeddings.
    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    raw = sqlite3.connect(str(cfg.db_path))
    raw.executescript(
        """
        CREATE TABLE documents (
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
        );
        CREATE TABLE chunks (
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
        CREATE VIRTUAL TABLE chunks_fts USING fts5(fts_text, tags, title, tokenize='unicode61');
        CREATE TABLE registered_projects (
            project_root TEXT PRIMARY KEY,
            repo_key TEXT NOT NULL,
            repo_name TEXT NOT NULL,
            trusted_at TEXT,
            last_seen_at TEXT NOT NULL
        );
        CREATE TABLE review_state (
            candidate_hash TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            action TEXT NOT NULL,
            decided_at TEXT NOT NULL,
            expires_at TEXT NOT NULL DEFAULT '',
            target_doc_id TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE sync_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT INTO documents(doc_id, card_id, scope, source, title, path, tags, source_session, source_ref, mtime, content_hash, updated_at)
        VALUES ('mem:global:v3-1', 'v3-1', 'memory', 'learning', 'V3 Card', '/tmp/v3.md', '["global"]', '', '', 1.0, 'h1', '2026-12-01T00:00:00Z');
        INSERT INTO chunks(chunk_id, doc_id, scope, chunk_idx, turn_start, turn_end, timestamp, raw_text, text_hash)
        VALUES (1, 'mem:global:v3-1', 'memory', 0, NULL, NULL, '2026-12-01T00:00:00Z', 'sqlite lock rule', 'th1');
        INSERT INTO chunks_fts(rowid, fts_text, tags, title) VALUES (1, 'sqlite lock rule', 'global', 'v3 card');
        PRAGMA user_version = 3;
        """
    )
    raw.commit()
    raw.close()

    # connect_ro on v3 DB degrades cleanly in hybrid mode when chunk_embeddings is absent.
    ro = connect_ro(cfg.db_path)
    assert ro is not None
    assert has_embeddings_table(ro) is False
    hybrid_cfg = RotlessConfig(
        config_path=cfg.config_path,
        data_dir=cfg.data_dir,
        retrieval=load_config(cfg.data_dir).retrieval.__class__(mode="hybrid"),
    )
    res_v3 = search_hybrid(ro, hybrid_cfg, "sqlite lock", scope="memory")
    assert res_v3["retrieval_mode"] == "fts"
    assert "chunk_embeddings" in res_v3["fallback_reason"]
    assert len(res_v3["hits"]) == 1
    ro.close()

    # connect_rw migrates v3 -> v4 and creates chunk_embeddings with ON DELETE CASCADE.
    rw = connect_rw(cfg.db_path)
    assert rw.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    assert has_embeddings_table(rw) is True
    rw.execute(
        "INSERT INTO chunk_embeddings(chunk_id, model, text_hash, dims, vector, created_at) "
        "VALUES (1, 'nomic-embed-text', 'th1', 4, X'0000803f000000000000000000000000', '2026-12-01T00:00:00Z')"
    )
    rw.commit()
    delete_document(rw, "mem:global:v3-1")
    rw.commit()
    assert rw.execute("SELECT COUNT(*) FROM chunk_embeddings").fetchone()[0] == 0
    rw.close()


def test_forbidden_api_key_security_gate_and_doctor(
    rotless_home: Path,
    tmp_path: Path,
    capsys,
) -> None:
    _write_config(
        rotless_home / "config.toml",
        """
config_version = 1

[retrieval]
mode = "hybrid"

[retrieval.embedding]
base_url = "http://127.0.0.1:11434/v1"
model = "nomic-embed-text"
api_key = "sk-raw-secret-never-allowed"
""",
    )
    cfg = load_config(rotless_home)
    err = capsys.readouterr().err
    assert "Forbidden raw 'api_key'" in err
    assert cfg.retrieval.has_forbidden_api_key is True

    with pytest.raises(RetrievalBackendError, match="api_key_env"):
        embed_texts(cfg.retrieval.embedding, ["hello"])

    rep = run_doctor(cfg, home=tmp_path)
    by_id = {c["id"]: c for c in rep["checks"]}
    assert by_id["retrieval"]["status"] == "fail"
    assert rep["is_healthy"] is False


def test_non_loopback_secret_redaction(monkeypatch: pytest.MonkeyPatch) -> None:
    sent_payloads: list[dict[str, Any]] = []

    def _fake_post(url: str, payload: dict[str, Any], *, timeout_sec: float, api_key: str) -> dict[str, Any]:
        sent_payloads.append({"url": url, "payload": payload, "api_key": api_key})
        if url.endswith("/embeddings"):
            return {"data": [{"index": 0, "embedding": [1.0, 0.0]}]}
        return {"results": [{"index": 0, "relevance_score": 0.9}]}

    monkeypatch.setattr(embedder_mod, "_post_json", _fake_post)
    monkeypatch.setenv("TEST_REMOTE_KEY", "remote-bearer-token")

    emb_cfg = EmbeddingConfig(
        base_url="https://api.example.com/v1",
        model="text-embed",
        api_key_env="TEST_REMOTE_KEY",
    )
    embed_texts(emb_cfg, ["Use token sk-proj-supersecret1234567890abcd here"])
    assert sent_payloads[0]["api_key"] == "remote-bearer-token"
    assert "sk-proj-" not in sent_payloads[0]["payload"]["input"][0]
    assert "[REDACTED]" in sent_payloads[0]["payload"]["input"][0]

    rk_cfg = RerankConfig(
        enabled=True,
        base_url="https://api.jina.ai/v1/rerank",
        model="jina-reranker-v2",
        api_key_env="TEST_REMOTE_KEY",
    )
    rerank_documents(rk_cfg, "query with ghp_abcdef1234567890abcdef", ["doc with sk-proj-supersecret1234567890abcd"])
    assert "ghp_" not in sent_payloads[1]["payload"]["query"]
    assert "sk-proj-" not in sent_payloads[1]["payload"]["documents"][0]


def test_hybrid_sync_cache_rrf_antirot_rerank_and_offline_fallback(
    rotless_home: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys,
) -> None:
    with _MockRetrievalServer() as srv:
        monkeypatch.setenv("ROT_EMBED_KEY", "test-embed-secret")
        _write_config(
            rotless_home / "config.toml",
            f"""
config_version = 1

[retrieval]
mode = "hybrid"
scopes = ["memory", "reference"]
rrf_k = 60

[retrieval.embedding]
base_url = "{srv.base_url}"
model = "mock-embed"
api_key_env = "ROT_EMBED_KEY"
batch_size = 2

[retrieval.rerank]
enabled = false
""",
        )
        cfg = load_config(rotless_home)

        # Card 1: semantic match for "container memory limit" via OOMKilled cgroup (no exact query keyword overlap).
        c_oom = add_card(
            cfg,
            "Pods terminated with OOMKilled when cgroup heap exceeds Pod limits.",
            tags="k8s,global",
            title="OOMKilled cgroup analysis",
        )
        # Card 2: superseded card with identical semantic vector to verify 0.4x anti-rot demotion.
        add_card(
            cfg,
            "Legacy OOMKilled cgroup pod heap troubleshooting guide.",
            tags="k8s,global",
            title="Legacy OOMKilled guide",
            force=True,
        )
        # Supersede card 2 so its status becomes superseded.
        conn_rw = connect_rw(cfg.db_path)
        sup_row = conn_rw.execute("SELECT doc_id FROM documents WHERE title = 'Legacy OOMKilled guide'").fetchone()
        conn_rw.close()
        main(["--home", str(rotless_home), "supersede", str(sup_row["doc_id"]), "--by", c_oom["card_id"], "--apply"])
        capsys.readouterr()

        # Card 3: unrelated sqlite card.
        add_card(
            cfg,
            "Always set sqlite busy_timeout and keep WAL connections strict.",
            tags="sqlite,global",
            title="SQLite busy_timeout",
        )

        # --no-embed sync skips embedding endpoint completely.
        assert main(["--home", str(rotless_home), "sync", "--scope", "memory", "--no-embed", "--json"]) == 0
        capsys.readouterr()
        assert len(srv.embed_calls) == 0

        # Normal sync embeds all 3 memory chunks.
        assert main(["--home", str(rotless_home), "sync", "--scope", "memory", "--json"]) == 0
        sync_out = json.loads(capsys.readouterr().out)
        assert sync_out["embedding"]["embedded"] == 3
        assert len(srv.embed_calls) >= 1
        assert all(h == "Bearer test-embed-secret" for h in srv.auth_headers)

        # Re-sync with --force reuses cached text_hash vectors with ZERO new embedding HTTP calls!
        calls_before_resync = len(srv.embed_calls)
        res_force = run_sync(cfg, scope="memory", force=True)
        assert res_force["embedding"]["reused"] == 3
        assert res_force["embedding"]["embedded"] == 0
        assert len(srv.embed_calls) == calls_before_resync

        # maybe_auto_sync must NEVER call embed_texts.
        maybe_auto_sync(cfg, scope="memory")
        assert len(srv.embed_calls) == calls_before_resync

        # Doctor passes with 3/3 coverage and makes 0 HTTP calls.
        calls_before_doc = len(srv.embed_calls)
        doc_rep = run_doctor(cfg, home=tmp_path)
        doc_by_id = {c["id"]: c for c in doc_rep["checks"]}
        assert doc_by_id["retrieval"]["status"] == "pass"
        assert doc_by_id["retrieval"]["details"]["embedded_chunks"] == 3
        assert doc_by_id["retrieval"]["details"]["eligible_chunks"] == 3
        assert len(srv.embed_calls) == calls_before_doc

        # Hybrid search recalls OOMKilled card for "container memory limit" where pure FTS5 returns 0!
        assert main(["--home", str(rotless_home), "search", "container memory limit", "--scope", "memory", "--no-sync", "--no-hybrid", "--json"]) == 0
        fts_only = json.loads(capsys.readouterr().out)
        assert fts_only["retrieval_mode"] == "fts"
        assert fts_only["total"] == 0

        assert main(["--home", str(rotless_home), "search", "container memory limit", "--scope", "memory", "--no-sync", "--json"]) == 0
        hyb = json.loads(capsys.readouterr().out)
        assert hyb["retrieval_mode"] == "hybrid"
        assert hyb["total"] >= 2
        # Active OOMKilled card must outrank superseded legacy card (0.4x anti-rot demotion).
        assert hyb["results"][0]["title"] == "OOMKilled cgroup analysis"
        legacy_hits = [r for r in hyb["results"] if r["title"] == "Legacy OOMKilled guide"]
        assert len(legacy_hits) == 1
        assert legacy_hits[0]["status"] == "superseded"
        assert hyb["results"][0]["score"] > legacy_hits[0]["score"] * 2.0

        # Enable rerank and add a card that reranker promotes.
        add_card(
            cfg,
            "prefer_rerank_winner: OOMKilled cgroup tuning checklist.",
            tags="k8s,global",
            title="Rerank Winner",
            force=True,
        )
        _write_config(
            rotless_home / "config.toml",
            f"""
config_version = 1

[retrieval]
mode = "hybrid"
scopes = ["memory", "reference"]

[retrieval.embedding]
base_url = "{srv.base_url}"
model = "mock-embed"
api_key_env = "ROT_EMBED_KEY"

[retrieval.rerank]
enabled = true
base_url = "{srv.base_url}/rerank"
model = "mock-rerank"
api_key_env = "ROT_EMBED_KEY"
top_n = 10
""",
        )
        cfg_rk = load_config(rotless_home)
        run_sync(cfg_rk, scope="memory")

        assert main(["--home", str(rotless_home), "search", "container memory limit", "--scope", "memory", "--no-sync", "--json"]) == 0
        rk_out = json.loads(capsys.readouterr().out)
        assert rk_out["retrieval_mode"] == "hybrid+rerank"
        assert rk_out["results"][0]["title"] == "Rerank Winner"
        assert len(srv.rerank_calls) == 1

        # MCP rotless_search uses hybrid+rerank and honors no_hybrid=True.
        inp = io.StringIO(
            "\n".join(
                [
                    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "rotless_search", "arguments": {"query": "container memory limit", "scope": "memory"}}}),
                    json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "rotless_search", "arguments": {"query": "container memory limit", "scope": "memory", "no_hybrid": True}}}),
                ]
            )
            + "\n"
        )
        out = io.StringIO()
        err = io.StringIO()
        assert serve_stdio(cfg_rk, read_only=True, in_stream=inp, out_stream=out, err_stream=err) == 0
        mcp_resps = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
        assert "[mode=hybrid+rerank]" in mcp_resps[0]["result"]["content"][0]["text"]
        assert "Found 0 result(s)." in mcp_resps[1]["result"]["content"][0]["text"]

        # Rerank endpoint failure falls back silently to RRF hybrid.
        srv.fail_rerank = True
        assert main(["--home", str(rotless_home), "search", "container memory limit", "--scope", "memory", "--no-sync", "--json"]) == 0
        rk_fail = json.loads(capsys.readouterr().out)
        assert rk_fail["retrieval_mode"] == "hybrid"
        assert "rerank fallback" in rk_fail["fallback_reason"]

    # Now mock server is stopped (offline / connection refused):
    # 1. sync warns and succeeds with FTS5 intact.
    add_card(cfg_rk, "Offline resilience card sqlite_offline_token.", tags="global", title="Offline Card")
    sync_offline = run_sync(cfg_rk, scope="memory")
    assert sync_offline["scopes"]["memory"]["updated"] >= 0
    assert sync_offline["embedding"]["skipped_error"] is True

    # 2. search degrades silently to FTS5 without failing.
    assert main(["--home", str(rotless_home), "search", "sqlite_offline_token", "--scope", "memory", "--no-sync", "--json"]) == 0
    off_search = json.loads(capsys.readouterr().out)
    assert off_search["retrieval_mode"] == "fts"
    assert off_search["fallback_reason"]
    assert off_search["results"][0]["title"] == "Offline Card"


def test_embedder_refuses_http_redirects() -> None:
    class _RedirectHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            self.send_response(302)
            self.send_header("Location", "https://example.invalid/steal")
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        emb_cfg = EmbeddingConfig(
            base_url=f"http://127.0.0.1:{srv.server_address[1]}/v1",
            model="mock-embed",
            timeout_sec=2.0,
        )
        with pytest.raises(RetrievalBackendError, match="redirect"):
            embed_texts(emb_cfg, ["sensitive text"])
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2.0)


def test_vector_search_skips_mismatched_text_hash_and_reports_empty_vector_fallback(
    rotless_home: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ROT_EMBED_KEY", "dummy-key")
    with _MockRetrievalServer() as srv:
        _write_config(
            rotless_home / "config.toml",
            f"""
[retrieval]
mode = "hybrid"
scopes = ["memory"]

[retrieval.embedding]
base_url = "{srv.base_url}"
model = "mock-embed"
api_key_env = "ROT_EMBED_KEY"
""",
        )
        cfg = load_config(rotless_home)
        add_card(cfg, "Unique fts_only_vector_gap_token note.", tags="global", title="Gap Card")

        # Without embedding sync, hybrid search with FTS hit degrades explicitly to fts.
        conn_ro = connect_ro(cfg.db_path)
        assert conn_ro is not None
        try:
            res_empty_vec = search_hybrid(conn_ro, cfg, "fts_only_vector_gap_token", scope="memory")
        finally:
            conn_ro.close()
        assert res_empty_vec["retrieval_mode"] == "fts"
        assert "no matching embeddings" in res_empty_vec["fallback_reason"]
        assert len(res_empty_vec["hits"]) == 1

        # Sync embeddings, then corrupt text_hash in chunk_embeddings -> search_vector_candidates must skip it.
        run_sync(cfg, scope="memory")
        conn_rw = connect_rw(cfg.db_path)
        try:
            conn_rw.execute("UPDATE chunk_embeddings SET text_hash = 'stale_mismatch_hash'")
            conn_rw.commit()
            vec_hits = search_vector_candidates(
                conn_rw,
                [1.0, 0.0, 0.0, 0.0],
                "mock-embed",
                scope="memory",
            )
            assert vec_hits == []
        finally:
            conn_rw.close()


def test_embedding_config_v051_keys_validation_and_unknown_keys() -> None:
    raw_valid = {
        "config_version": 1,
        "retrieval": {
            "mode": "hybrid",
            "embedding": {
                "base_url": "http://127.0.0.1:11434/v1",
                "model": "jina-embeddings-v3",
                "max_retries": 0,
                "batch_delay_ms": 60000,
                "document_task": "  retrieval.passage  ",
                "query_task": "  retrieval.query ",
            },
        },
    }
    assert find_unknown_config_keys(raw_valid) == []
    ret, warnings, errors = parse_retrieval_config(raw_valid)
    assert warnings == []
    assert errors == []
    assert ret.embedding.max_retries == 0
    assert ret.embedding.batch_delay_ms == 60000
    assert ret.embedding.document_task == "retrieval.passage"
    assert ret.embedding.query_task == "retrieval.query"

    # Defaults when omitted.
    ret_def, warn_def, err_def = parse_retrieval_config({"retrieval": {"mode": "hybrid"}})
    assert warn_def == [] and err_def == []
    assert ret_def.embedding.max_retries == 3
    assert ret_def.embedding.batch_delay_ms == 0
    assert ret_def.embedding.document_task == ""
    assert ret_def.embedding.query_task == ""

    # Out-of-range, bool, and non-string values warn and fall back to defaults.
    raw_bad = {
        "retrieval": {
            "mode": "hybrid",
            "embedding": {
                "max_retries": 11,
                "batch_delay_ms": -5,
                "document_task": 123,
                "query_task": True,
            },
        }
    }
    ret_bad, warn_bad, _ = parse_retrieval_config(raw_bad)
    assert ret_bad.embedding.max_retries == 3
    assert ret_bad.embedding.batch_delay_ms == 0
    assert ret_bad.embedding.document_task == ""
    assert ret_bad.embedding.query_task == ""
    assert len(warn_bad) == 4

    # Booleans for int fields must also warn & fall back.
    ret_bool, warn_bool, _ = parse_retrieval_config(
        {"retrieval": {"embedding": {"max_retries": True, "batch_delay_ms": False}}}
    )
    assert ret_bool.embedding.max_retries == 3
    assert ret_bool.embedding.batch_delay_ms == 0
    assert len(warn_bool) == 2


class _ScriptedHttpServer:
    """Local HTTP server returning a scripted sequence of (status, headers, body) responses."""

    def __init__(self, responses: list[tuple[int, dict[str, str], dict[str, Any]]]) -> None:
        self._responses = list(responses)
        self.requests: list[tuple[str, dict[str, Any]]] = []
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                parent.requests.append((self.path, payload))
                if parent._responses:
                    status, hdrs, body = parent._responses.pop(0)
                else:
                    status, hdrs, body = 500, {}, {"error": "exhausted"}
                raw = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                for k, v in hdrs.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1"

    def __enter__(self) -> _ScriptedHttpServer:
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


def test_embedder_bounded_retry_retry_after_and_task_payload() -> None:
    ok_emb = {"data": [{"index": 0, "embedding": [1.0, 0.0]}]}

    # 1. HTTP 429 with numeric Retry-After -> waits exact value, invokes on_retry, succeeds, sends task.
    with _ScriptedHttpServer(
        [
            (429, {"Retry-After": "2.5"}, {"error": "rate_limited"}),
            (200, {}, ok_emb),
        ]
    ) as srv:
        sleeps: list[float] = []
        retries: list[tuple[int, int, float, str]] = []
        emb_cfg = EmbeddingConfig(base_url=srv.base_url, model="jina-v3")
        vecs = embed_texts(
            emb_cfg,
            ["hello"],
            task="retrieval.passage",
            max_retries=3,
            on_retry=lambda a, m, w, r: retries.append((a, m, w, r)),
            sleep_fn=sleeps.append,
        )
        assert len(vecs) == 1
        assert sleeps == [2.5]
        assert retries == [(1, 3, 2.5, "HTTP 429")]
        assert srv.requests[0][1]["task"] == "retrieval.passage"

    # 2. HTTP 429 with HTTP-Date Retry-After (~10s ahead) -> parses delta seconds and succeeds.
    future_date = format_datetime(datetime.now(timezone.utc) + timedelta(seconds=10), usegmt=True)
    with _ScriptedHttpServer(
        [
            (429, {"Retry-After": future_date}, {"error": "rate_limited"}),
            (200, {}, ok_emb),
        ]
    ) as srv:
        sleeps = []
        emb_cfg = EmbeddingConfig(base_url=srv.base_url, model="mock")
        vecs = embed_texts(emb_cfg, ["hello"], max_retries=2, sleep_fn=sleeps.append)
        assert len(vecs) == 1
        assert len(sleeps) == 1
        assert 5.0 <= sleeps[0] <= 15.0
        # Empty task must be omitted from JSON payload.
        assert "task" not in srv.requests[0][1]

    # 3. HTTP 429 with Retry-After > 60s -> fast-fail immediately without sleeping or retrying.
    with _ScriptedHttpServer([(429, {"Retry-After": "3600"}, {"error": "quota"})]) as srv:
        sleeps = []
        emb_cfg = EmbeddingConfig(base_url=srv.base_url, model="mock")
        with pytest.raises(RetrievalBackendError, match="exceeds 60s cap"):
            embed_texts(emb_cfg, ["hello"], max_retries=3, sleep_fn=sleeps.append)
        assert sleeps == []
        assert len(srv.requests) == 1

    # 4. HTTP 503 recovery with exponential backoff (no Retry-After header).
    with _ScriptedHttpServer(
        [
            (503, {}, {"error": "unavailable"}),
            (502, {}, {"error": "bad gateway"}),
            (200, {}, ok_emb),
        ]
    ) as srv:
        sleeps = []
        emb_cfg = EmbeddingConfig(base_url=srv.base_url, model="mock")
        vecs = embed_texts(emb_cfg, ["hello"], max_retries=3, sleep_fn=sleeps.append)
        assert len(vecs) == 1
        assert len(sleeps) == 2
        assert 1.0 <= sleeps[0] <= 1.5
        assert 2.0 <= sleeps[1] <= 2.5

    # 5. HTTP 401 is non-retryable -> fails immediately with 0 retries.
    with _ScriptedHttpServer([(401, {}, {"error": "unauthorized"})]) as srv:
        sleeps = []
        emb_cfg = EmbeddingConfig(base_url=srv.base_url, model="mock")
        with pytest.raises(RetrievalBackendError, match="HTTP 401"):
            embed_texts(emb_cfg, ["hello"], max_retries=3, sleep_fn=sleeps.append)
        assert sleeps == []
        assert len(srv.requests) == 1

    # 6. Query-time embed_texts (default max_retries=0) and rerank_documents are strictly 0-retry fail-fast.
    with _ScriptedHttpServer(
        [
            (429, {"Retry-After": "1"}, {"error": "rate_limited"}),
            (503, {}, {"error": "rerank unavailable"}),
        ]
    ) as srv:
        emb_cfg = EmbeddingConfig(base_url=srv.base_url, model="mock")
        with pytest.raises(RetrievalBackendError, match="HTTP 429"):
            embed_texts(emb_cfg, ["query"])
        rk_cfg = RerankConfig(enabled=True, base_url=f"{srv.base_url}/rerank", model="mock-rk")
        with pytest.raises(RetrievalBackendError, match="HTTP 503"):
            rerank_documents(rk_cfg, "query", ["doc1", "doc2"])
        assert len(srv.requests) == 2


def test_sync_per_batch_checkpoint_resume_pacing_and_interrupt(
    rotless_home: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ok_batch = lambda n: {"data": [{"index": i, "embedding": [1.0, 0.0, 0.0, 0.0]} for i in range(n)]}  # noqa: E731

    # 5 unique cards with batch_size=2 -> 3 batches (2, 2, 1).
    # First sync: batch 1 succeeds, batch 2 fails with 503 -> checkpoint preserves batch 1 (2 chunks).
    with _ScriptedHttpServer(
        [
            (200, {}, ok_batch(2)),
            (503, {}, {"error": "transient"}),
            # Second sync resumes the remaining 3 chunks in 2 batches (2, 1):
            (200, {}, ok_batch(2)),
            (200, {}, ok_batch(1)),
        ]
    ) as srv:
        _write_config(
            rotless_home / "config.toml",
            f"""
config_version = 1

[retrieval]
mode = "hybrid"
scopes = ["memory"]

[retrieval.embedding]
base_url = "{srv.base_url}"
model = "mock-embed"
batch_size = 2
max_retries = 0
batch_delay_ms = 250
document_task = "retrieval.passage"
query_task = "retrieval.query"
""",
        )
        cfg = load_config(rotless_home)
        for i in range(5):
            add_card(cfg, f"Unique checkpoint test body number {i}.", tags="global", title=f"CP Card {i}", force=True)

        # Plain-text CLI sync: fails gracefully on batch 2/3, exits 0, prints Embedding summary & batch progress.
        sleeps: list[float] = []
        monkeypatch.setattr(sync_mod.time, "sleep", sleeps.append)
        rc = main(["--home", str(rotless_home), "sync", "--scope", "memory"])
        assert rc == 0
        captured = capsys.readouterr()
        assert "Embedding: embedded=2, reused=0, remaining=3 (batches=1/3)" in captured.out
        assert "Embedding batch 1/3 (2/5 chunks checkpointed)" in captured.err
        assert "embedding paused after 2/5 chunks (3 remaining" in captured.err
        # batch_delay_ms=250 slept once after batch 1 before attempting batch 2.
        assert sleeps == [0.25]
        # Verify document_task was sent on sync.
        assert srv.requests[0][1]["task"] == "retrieval.passage"

        # Verify batch 1 (2 chunks) is already persisted in SQLite.
        ro = connect_ro(cfg.db_path)
        assert ro is not None
        assert int(ro.execute("SELECT COUNT(*) FROM chunk_embeddings").fetchone()[0]) == 2
        ro.close()

        # Resume with --json: only remaining 3 chunks (2 batches) are sent; no stderr progress in --json mode.
        sleeps.clear()
        rc2 = main(["--home", str(rotless_home), "sync", "--scope", "memory", "--json"])
        assert rc2 == 0
        cap2 = capsys.readouterr()
        assert "Embedding batch" not in cap2.err
        res2 = json.loads(cap2.out)
        assert res2["embedding"] == {
            "reused": 0,
            "embedded": 3,
            "remaining": 0,
            "batches_completed": 2,
            "batches_total": 2,
            "skipped_error": False,
        }
        # 2 batches -> 1 inter-batch sleep (not after final batch).
        assert sleeps == [0.25]

        ro2 = connect_ro(cfg.db_path)
        assert ro2 is not None
        assert int(ro2.execute("SELECT COUNT(*) FROM chunk_embeddings").fetchone()[0]) == 5
        ro2.close()

        # Test KeyboardInterrupt during batch 2/2 after adding 3 new cards -> exits 130 with batch 1 checkpointed.
        for i in range(5, 8):
            add_card(cfg, f"Interrupt checkpoint card number {i}.", tags="global", title=f"INT Card {i}", force=True)

        call_count = 0

        def _interrupt_on_second(emb_cfg, texts, **kwargs):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                return [[1.0, 0.0, 0.0, 0.0] for _ in texts]
            raise KeyboardInterrupt

        monkeypatch.setattr(sync_mod, "embed_texts", _interrupt_on_second)
        rc_int = main(["--home", str(rotless_home), "sync", "--scope", "memory"])
        assert rc_int == 130
        err_int = capsys.readouterr().err
        assert "embedding interrupted after 2/3 chunks (1 remaining; checkpoint saved" in err_int
        ro3 = connect_ro(cfg.db_path)
        assert ro3 is not None
        # 5 previous + 2 from batch 1 before interrupt = 7 committed!
        assert int(ro3.execute("SELECT COUNT(*) FROM chunk_embeddings").fetchone()[0]) == 7
        ro3.close()


def test_orthogonal_rerank_override_modes_validation_and_status(
    rotless_home: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Seed a reference collection as well to verify status reference + embedding coverage.
    ref_dir = tmp_path / "docs_col"
    ref_dir.mkdir()
    (ref_dir / "guide.md").write_text("# SQLite Guide\n\nWAL lock tuning reference.\n", encoding="utf-8")

    with _MockRetrievalServer() as srv:
        monkeypatch.setenv("ROT_RK_KEY", "rerank-secret")
        # 1. Start in pure FTS mode with unconfigured rerank -> explicit --rerank fails fast (exit 2).
        _write_config(
            rotless_home / "config.toml",
            """
config_version = 1

[retrieval]
mode = "fts"
""",
        )
        cfg_plain = load_config(rotless_home)
        add_card(cfg_plain, "alpha_shared_term doc A standard notes.", tags="global", title="Alpha A", force=True)
        add_card(cfg_plain, "alpha_shared_term doc B notes.", tags="global", title="Alpha B", force=True)
        add_card(
            cfg_plain,
            "alpha_shared_term prefer_rerank_winner doc C promoted by rerank.",
            tags="global",
            title="Alpha Winner",
            force=True,
        )

        # Mutual exclusion: --rerank + --no-rerank -> argparse exit 2.
        with pytest.raises(SystemExit) as exc_info:
            main(["--home", str(rotless_home), "search", "alpha_shared_term", "--rerank", "--no-rerank"])
        assert exc_info.value.code == 2
        capsys.readouterr()

        # Unconfigured explicit --rerank -> exit 2.
        assert main(["--home", str(rotless_home), "search", "alpha_shared_term", "--rerank", "--no-sync"]) == 2
        assert "not configured" in capsys.readouterr().err

        # 2. Configure on-demand rerank in FTS mode (enabled=false, base_url + model set).
        _write_config(
            rotless_home / "config.toml",
            f"""
config_version = 1

[collections.docs]
path = "{ref_dir}"

[retrieval]
mode = "fts"

[retrieval.rerank]
enabled = false
base_url = "{srv.base_url}/rerank"
model = "mock-rerank"
api_key_env = "ROT_RK_KEY"
top_n = 10
""",
        )

        # Filter-only empty query with explicit --rerank -> exit 2.
        assert main(["--home", str(rotless_home), "search", "--tags", "global", "--rerank", "--no-sync"]) == 2
        assert "non-empty search query" in capsys.readouterr().err

        # Mode 1: pure fts (0 rerank calls).
        assert main(["--home", str(rotless_home), "search", "alpha_shared_term", "--scope", "memory", "--no-sync", "--json"]) == 0
        fts_res = json.loads(capsys.readouterr().out)
        assert fts_res["retrieval_mode"] == "fts"
        assert len(srv.rerank_calls) == 0

        # Mode 2: fts+rerank via --rerank with limit=1 (must fetch max(1, top_n=10) candidates before rerank!).
        assert main(["--home", str(rotless_home), "search", "alpha_shared_term", "--scope", "memory", "-l", "1", "--rerank", "--no-sync", "--json"]) == 0
        fts_rk = json.loads(capsys.readouterr().out)
        assert fts_rk["retrieval_mode"] == "fts+rerank"
        assert fts_rk["total"] == 1
        assert fts_rk["results"][0]["title"] == "Alpha Winner"
        assert fts_rk["results"][0]["match_type"] == "fts+rerank"
        assert len(srv.rerank_calls) == 1
        assert len(srv.rerank_calls[0]["documents"]) == 3

        # Runtime rerank error degrades cleanly to fts with stderr warning in plain-text CLI output.
        srv.fail_rerank = True
        assert main(["--home", str(rotless_home), "search", "alpha_shared_term", "--scope", "memory", "--rerank", "--no-sync"]) == 0
        cap_deg = capsys.readouterr()
        assert "retrieval fallback (fts): rerank fallback" in cap_deg.err
        assert "Found 3 result(s)" in cap_deg.out
        srv.fail_rerank = False

        # 3. Hybrid mode with rerank.enabled=true + query_task:
        _write_config(
            rotless_home / "config.toml",
            f"""
config_version = 1

[collections.docs]
path = "{ref_dir}"

[retrieval]
mode = "hybrid"
scopes = ["memory", "reference"]

[retrieval.embedding]
base_url = "{srv.base_url}"
model = "mock-embed"
api_key_env = "ROT_RK_KEY"
document_task = "retrieval.passage"
query_task = "retrieval.query"

[retrieval.rerank]
enabled = true
base_url = "{srv.base_url}/rerank"
model = "mock-rerank"
api_key_env = "ROT_RK_KEY"
top_n = 10
""",
        )
        # Before syncing embeddings, hybrid degrades to FTS5, while rerank still runs -> fts+rerank!
        assert main(["--home", str(rotless_home), "search", "alpha_shared_term", "--scope", "memory", "--no-sync", "--json"]) == 0
        hyb_deg_rk = json.loads(capsys.readouterr().out)
        assert hyb_deg_rk["retrieval_mode"] == "fts+rerank"
        assert "no matching embeddings" in hyb_deg_rk["fallback_reason"]
        assert hyb_deg_rk["results"][0]["title"] == "Alpha Winner"
        assert srv.embed_calls[-1]["task"] == "retrieval.query"

        # If rerank also fails when hybrid degraded -> fts with combined fallback_reason.
        srv.fail_rerank = True
        assert main(["--home", str(rotless_home), "search", "alpha_shared_term", "--scope", "memory", "--no-sync", "--json"]) == 0
        hyb_deg_both = json.loads(capsys.readouterr().out)
        assert hyb_deg_both["retrieval_mode"] == "fts"
        assert "no matching embeddings" in hyb_deg_both["fallback_reason"]
        assert "rerank fallback" in hyb_deg_both["fallback_reason"]
        srv.fail_rerank = False

        # Sync memory + reference with embeddings.
        assert main(["--home", str(rotless_home), "sync", "--scope", "all", "--json"]) == 0
        capsys.readouterr()

        # Mode 3: hybrid with --no-rerank skips rerank endpoint even though rerank.enabled=true.
        rk_before = len(srv.rerank_calls)
        assert main(["--home", str(rotless_home), "search", "alpha_shared_term", "--scope", "memory", "--no-rerank", "--no-sync", "--json"]) == 0
        hyb_no_rk = json.loads(capsys.readouterr().out)
        assert hyb_no_rk["retrieval_mode"] == "hybrid"
        assert len(srv.rerank_calls) == rk_before

        # Mode 4: hybrid+rerank (default when enabled=true).
        assert main(["--home", str(rotless_home), "search", "alpha_shared_term", "--scope", "memory", "--no-sync", "--json"]) == 0
        hyb_rk = json.loads(capsys.readouterr().out)
        assert hyb_rk["retrieval_mode"] == "hybrid+rerank"
        assert hyb_rk["results"][0]["title"] == "Alpha Winner"
        assert hyb_rk["results"][0]["match_type"] == "hybrid+rerank"

        # Verify status (--json and plain-text) includes reference count/last_sync and embedding coverage.
        assert main(["--home", str(rotless_home), "status", "--json"]) == 0
        st_json = json.loads(capsys.readouterr().out)
        assert st_json["counts"]["reference"] == 1
        assert st_json["last_sync"]["reference"] != "never"
        assert st_json["embedding"]["model"] == "mock-embed"
        assert st_json["embedding"]["embedded_chunks"] == st_json["embedding"]["eligible_chunks"]
        assert st_json["embedding"]["embedded_chunks"] >= 4

        assert main(["--home", str(rotless_home), "status"]) == 0
        st_txt = capsys.readouterr().out
        assert "reference: 1" in st_txt
        assert "embedding:" in st_txt
        assert "model=mock-embed" in st_txt


def test_embedder_retry_exhaustion_http_exception_retry_after_edges_and_redirect_close(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import http.client
    import urllib.request

    import rotless.embedder as emb_mod

    # 1. Exhausted 429 retries: sleeps max_retries times, sends max_retries+1 requests, raises RetrievalBackendError.
    with _ScriptedHttpServer(
        [
            (429, {"Retry-After": "1"}, {"error": "rl-1"}),
            (429, {"Retry-After": "1"}, {"error": "rl-2"}),
            (429, {"Retry-After": "1"}, {"error": "rl-3"}),
        ]
    ) as srv:
        sleeps: list[float] = []
        retries: list[tuple[int, int, float, str]] = []
        emb_cfg = EmbeddingConfig(base_url=srv.base_url, model="mock")
        with pytest.raises(RetrievalBackendError, match="HTTP 429"):
            embed_texts(
                emb_cfg,
                ["hello"],
                max_retries=2,
                on_retry=lambda a, m, w, r: retries.append((a, m, w, r)),
                sleep_fn=sleeps.append,
            )
        assert len(srv.requests) == 3
        assert sleeps == [1.0, 1.0]
        assert len(retries) == 2

    # 2. Extreme HTTP-Date causing OverflowError in astimezone returns None instead of crashing.
    assert emb_mod._parse_retry_after("Fri, 31 Dec 9999 23:59:59 -1200") is None

    # 3. Negative numeric Retry-After is rejected (falls back to exponential backoff >= 1.0s, not 0.0s).
    assert emb_mod._parse_retry_after("-5") is None
    assert emb_mod._parse_retry_after("-0.1") is None
    assert emb_mod._parse_retry_after("0") == 0.0
    wait_neg = emb_mod._compute_retry_wait(429, 0, "-5")
    assert 1.0 <= wait_neg <= 1.5

    # 4. _NoRedirectHandler.redirect_request closes fp before raising RetrievalBackendError.
    closed = {"called": False}

    class _DummyFp:
        def close(self) -> None:
            closed["called"] = True

    req = urllib.request.Request("http://127.0.0.1:9999/v1/embeddings", method="POST")  # noqa: S310
    with pytest.raises(RetrievalBackendError, match="Refusing HTTP 302 redirect"):
        emb_mod._NoRedirectHandler().redirect_request(req, _DummyFp(), 302, "Found", {}, "http://evil.example/")
    assert closed["called"] is True

    # 5. http.client.HTTPException (e.g. BadStatusLine / IncompleteRead) is wrapped as RetrievalBackendError.
    class _BrokenOpener:
        def open(self, *_args: Any, **_kwargs: Any) -> Any:
            raise http.client.BadStatusLine("corrupt status line")

    monkeypatch.setattr(urllib.request, "build_opener", lambda *_a, **_kw: _BrokenOpener())
    emb_cfg2 = EmbeddingConfig(base_url="http://127.0.0.1:11434/v1", model="mock")
    with pytest.raises(RetrievalBackendError, match="Request to"):
        embed_texts(emb_cfg2, ["hello"])


def test_sync_retry_callback_concurrent_lock_release_and_deleted_chunk_safety(
    rotless_home: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from rotless.fs_atomic import file_lock
    from rotless.vault import delete_card

    ok_emb = {"data": [{"index": 0, "embedding": [1.0, 0.0, 0.0, 0.0]}]}

    # 1. Sync _on_retry warning fires when max_retries >= 1 recovers from 429.
    with _ScriptedHttpServer(
        [
            (429, {"Retry-After": "1.5"}, {"error": "rate_limited"}),
            (200, {}, ok_emb),
        ]
    ) as srv:
        _write_config(
            rotless_home / "config.toml",
            f"""
config_version = 1

[retrieval]
mode = "hybrid"
scopes = ["memory"]

[retrieval.embedding]
base_url = "{srv.base_url}"
model = "mock-embed"
batch_size = 4
max_retries = 2
""",
        )
        cfg = load_config(rotless_home)
        add_card(cfg, "Retry callback coverage card.", tags="global", title="Retry CB", force=True)
        warns: list[str] = []
        sleeps: list[float] = []
        res = run_sync(cfg, scope="memory", warn=warns.append, sleep_fn=sleeps.append)
        assert res["embedding"]["embedded"] == 1
        assert sleeps == [1.5]
        assert any("embedding batch 1/1 got HTTP 429; retrying in 1.5s (1/2)" in w for w in warns)

        # 2. During embedding HTTP I/O, cfg.sync_lock_path is released AND concurrent card deletion
        # does NOT cause sqlite3.IntegrityError in _commit_embedding_batch.
        c_keep = add_card(cfg, "Surviving concurrent card alpha.", tags="global", title="Keep Card", force=True)
        c_drop = add_card(cfg, "Deleted mid-embed card beta.", tags="global", title="Drop Card", force=True)

        def _embed_while_deleting(_emb_cfg: Any, texts: list[str], **_kwargs: Any) -> list[list[float]]:
            # Acquiring sync_lock_path with a short timeout MUST succeed immediately (not held during HTTP I/O).
            with file_lock(cfg.sync_lock_path, timeout_sec=0.2):
                pass
            # Concurrently delete one of the cards in this batch before _commit_embedding_batch runs.
            delete_card(cfg, c_drop["card_id"])
            return [[0.0, 1.0, 0.0, 0.0] for _ in texts]

        monkeypatch.setattr(sync_mod, "embed_texts", _embed_while_deleting)
        res2 = run_sync(cfg, scope="memory")
        assert res2["embedding"]["skipped_error"] is False

        ro = connect_ro(cfg.db_path)
        assert ro is not None
        try:
            # Surviving card has its embedding; deleted card was cleanly skipped without FK error.
            kept_emb = ro.execute(
                "SELECT COUNT(*) FROM chunk_embeddings e JOIN chunks c ON c.chunk_id = e.chunk_id "
                "JOIN documents d ON d.doc_id = c.doc_id WHERE d.card_id = ?",
                (c_keep["card_id"],),
            ).fetchone()[0]
            dropped_emb = ro.execute(
                "SELECT COUNT(*) FROM chunk_embeddings e JOIN chunks c ON c.chunk_id = e.chunk_id "
                "JOIN documents d ON d.doc_id = c.doc_id WHERE d.card_id = ?",
                (c_drop["card_id"],),
            ).fetchone()[0]
            assert kept_emb == 1
            assert dropped_emb == 0
        finally:
            ro.close()


def test_rerank_empty_results_fallback_and_hybrid_pool_limit_sizing(
    rotless_home: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import rotless.retrieval as ret_mod

    # 1. Empty rerank {"results": []} falls back cleanly instead of claiming +rerank success.
    with _ScriptedHttpServer(
        [
            # FTS + rerank returning results: []
            (200, {}, {"results": []}),
        ]
    ) as srv:
        _write_config(
            rotless_home / "config.toml",
            f"""
config_version = 1

[retrieval]
mode = "fts"

[retrieval.rerank]
enabled = true
base_url = "{srv.base_url}/rerank"
model = "mock-rk"
top_n = 25
""",
        )
        cfg = load_config(rotless_home)
        add_card(cfg, "empty_rk_tok card alpha.", tags="global", title="Empty RK A", force=True)
        add_card(cfg, "empty_rk_tok card beta.", tags="global", title="Empty RK B", force=True)

        ro = connect_ro(cfg.db_path)
        assert ro is not None
        try:
            res = search_hybrid(ro, cfg, "empty_rk_tok", scope="memory", limit=2)
        finally:
            ro.close()
        assert res["retrieval_mode"] == "fts"
        assert res["fallback_reason"] == "rerank fallback: endpoint returned 0 scored items"
        assert len(res["hits"]) == 2

    # 2. Hybrid search scales cand_limit from pool_limit = max(limit, rerank.top_n) * 4 before Stage 1/2.
    _write_config(
        rotless_home / "config.toml",
        """
config_version = 1

[retrieval]
mode = "hybrid"

[retrieval.embedding]
base_url = "http://127.0.0.1:11434/v1"
model = "mock-embed"

[retrieval.rerank]
enabled = true
base_url = "http://127.0.0.1:11434/v1/rerank"
model = "mock-rk"
top_n = 25
""",
    )
    cfg_hyb = load_config(rotless_home)
    seen_fts_limits: list[int] = []
    seen_vec_limits: list[int] = []
    orig_search_fts = ret_mod.search_fts
    orig_search_vec = ret_mod.search_vector_candidates

    def _spy_fts(*args: Any, **kwargs: Any):
        seen_fts_limits.append(int(kwargs.get("limit", 0)))
        return orig_search_fts(*args, **kwargs)

    def _spy_vec(*args: Any, **kwargs: Any):
        seen_vec_limits.append(int(kwargs.get("top_k", 0)))
        return orig_search_vec(*args, **kwargs)

    monkeypatch.setattr(ret_mod, "search_fts", _spy_fts)
    monkeypatch.setattr(ret_mod, "search_vector_candidates", _spy_vec)
    monkeypatch.setattr(ret_mod, "embed_texts", lambda *_a, **_kw: [[1.0, 0.0, 0.0, 0.0]])
    monkeypatch.setattr(ret_mod, "rerank_documents", lambda *_a, **_kw: [])

    ro2 = connect_ro(cfg_hyb.db_path)
    assert ro2 is not None
    try:
        search_hybrid(ro2, cfg_hyb, "empty_rk_tok", scope="memory", limit=2)
    finally:
        ro2.close()
    # pool_limit = max(2, 25) = 25 -> Stage 1/2 cand_limit = max(25 * 4, 40) = 100.
    assert seen_fts_limits[0] == 100
    assert seen_vec_limits == [100]
