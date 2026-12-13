"""Tests for Schema v4 chunk_embeddings, stdlib embedder/rerank, and hybrid retrieval."""

from __future__ import annotations

import io
import json
import os
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

import rotless.embedder as embedder_mod
from rotless.cli import main
from rotless.config import EmbeddingConfig, RerankConfig, RotlessConfig, load_config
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
