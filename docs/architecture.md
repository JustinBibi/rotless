# Architecture

## Layered Source of Truth

`rotless` separates **human-editable Markdown truth** from a **single disposable SQLite projection**:

1. **Global Vault**: `$XDG_DATA_HOME/rotless/memories/*.md` (default `~/.local/share/rotless/memories/`), or an optional decoupled directory via `[storage].memories_dir` (absolute/`~` path, symlinks refused, `0755`-compatible for Syncthing/Git while blocking `g+w`/`o+w`).
2. **Trusted Project Overlays**: `<repo>/.rotless/memories/*.md`, committed to Git for team sharing. Untrusted overlays are ignored by `warmup` and `sync` until explicitly authorized with `rotless trust`.
3. **Single SQLite Index**: `$XDG_DATA_HOME/rotless/index.sqlite` (`0600`), storing FTS5 tokens, chunk metadata, `registered_projects`, `review_state`, `card_efficacy`, and `sync_meta` (always local in `data_dir`, never placed in synced `memories_dir`). It can be deleted and rebuilt anytime via `rotless sync --force`.

## Unidirectional Module DAG

```text
Layer 4 (Entrypoints):  cli.py (lazy subcommand imports), mcp_server.py, integrations/*
Layer 3 (Use-Cases):    retrieval.py, warmup.py, sync.py, review.py, lint.py, handoff.py, vault.py, doctor.py, migrate.py
Layer 2 (Adapters):     store/ (conn, schema, search, state, embeddings), embedder.py, sessions/*, sources.py, trace_audit.py
Layer 1 (Pure Core):    models.py, config.py, fs_atomic.py, text_utils.py, anchors.py
```

## Concurrency & Warmup Freshness

- **`connect_ro(busy_timeout_ms=50)`**: Used by `warmup` and read commands via `file:...?mode=ro` URI + `PRAGMA query_only = ON`. Never switches WAL mode or executes DDL.
- **`connect_rw(busy_timeout_ms=5000)`**: Used by `vault`, `sync`, `trust`, `review`, and `doctor --fix --apply`. Pre-creates DB files with `0600` and applies migrations atomically via `PRAGMA user_version` (`SCHEMA_VERSION = 5`).
- **Schema v5 `card_efficacy`, v4 `chunk_embeddings` & v3 `aliases`**: `documents.aliases` stores JSON alias arrays (`connect_ro` falls back to `[]` on unmigrated v1/v2 DBs), and `upsert_document` indexes `tags + aliases` into `chunks_fts.tags` (`1.5x` BM25 weight) without rebuilding the 3-column FTS5 virtual table. Schema v4 adds the disposable `chunk_embeddings` table (`ON DELETE CASCADE` from `chunks`) storing L2-normalized little-endian `float32` BLOBs keyed by `(chunk_id, model)` and indexed by `(model, text_hash)` for zero-cost re-sync cache reuse (`connect_ro` cleanly falls back to FTS5 if absent on v1–v3 DBs). Schema v5 adds the local-only `card_efficacy` table keyed by `card_id` (deliberately without `ON DELETE CASCADE`, matching `review_state`, so `sync --force` preserves efficacy history; `connect_ro` cleanly falls back to `{}` on v1–v4 DBs). Multi-dimensional `search` filters (`--type`, `--status`, `--origin`, `--since`, `--collection`) are pushed directly into SQLite `WHERE` predicates before `LIMIT` and vector scanning.
- **Best-Effort Warmup Injection Telemetry**: After `warmup` selects its final cards (and only when `not explain` and `track_efficacy=True`), a direct non-blocking WAL write (`file:...?mode=rw`, `PRAGMA synchronous = NORMAL`, `busy_timeout_ms=20`, refusing symlinked DB/`-wal`/`-shm` sidecars) increments `card_efficacy.injections`, silently ignoring lock/read-only/schema errors so `<15ms` latency and offline resilience are preserved. Only cards where `hurt > helped` receive a gentle `-60.0` (`efficacy-hurt`) demotion during warmup scoring.
- **Direct Disk Read for Trusted Overlays**: `warmup` reads `<repo>/.rotless/memories/*.md` directly from disk (bounded to `200` files / `64KB` each) so `git pull`, `git checkout`, and `git worktree` switches take effect immediately without requiring a manual `rotless sync`.
- **FTS5 Consistency**: `chunks_fts.rowid` mirrors `chunks.chunk_id`, an `AFTER DELETE ON chunks` SQLite trigger prevents orphaned FTS5 entries, and `rotless doctor [--fix --apply]` audits and repairs any FTS5 desync, loose permissions, or orphaned `registered_projects` rows.

## Read-Only External Collections & Optional Hybrid Retrieval

- **External Knowledge Collections (`[collections.<name>]` / `--scope reference`)**: Configured exclusively in user-global `config.toml` (never loaded from repositories). `sources.collect_references` traverses directories iteratively with strict symlink confinement (`check_confined_path`), `glob`/`ignore` filtering, and frontmatter fallback (`title`, `tags`, `aliases`, `url`, `summary`, `updated_at`/`date`). External files are strictly read-only (`edit`, `rm`, `archive`, `verify`, `promote`, `supersede`, and `lint --fix` reject or skip `scope='reference'`), excluded from `warmup` and `maybe_auto_sync`, omitted from `--scope all` unless `include_in_all = true`, and wrapped in `fence_untrusted` on recall.
- **Opt-in Hybrid Semantic Retrieval (`[retrieval]` / `embedder.py` / `retrieval.py`)**: Pure offline FTS5 remains the zero-key default (`mode = "fts"`). When `mode = "hybrid"` is enabled, `embedder.py` uses pure stdlib `urllib.request` (16 MiB response cap, loopback proxy bypass, `api_key_env`-only auth with raw `api_key` rejected, and `redact_secrets` enforced before any non-loopback HTTP call). `sync.py` releases `.sync.lock` after Phase 1 SQLite commits and guards per-batch embedding I/O with a dedicated `.embed.lock` (using FK-safe `WHERE EXISTS` upserts and sync-only bounded `429`/`5xx` retries). `retrieval.py` fuses FTS5 BM25 and vector cosine similarity via Reciprocal Rank Fusion (RRF), applies `0.4x` anti-rot demotion to `stale`/`superseded`/`deprecated`/`archived` hits, supports orthogonal `--rerank`/`--no-rerank` (`fts`, `fts+rerank`, `hybrid`, `hybrid+rerank`), and silently degrades to FTS5 on any runtime backend error or `--no-hybrid`.
- **Session GC Whitelist Interop (`rotless ls --protected-sessions`)**: Reads global and trusted project memory cards directly from disk (`safe_iter_markdown`) without relying on SQLite index freshness, emitting deduplicated `source_session` whitelists for external GC scripts.

## MCP & Migration Safety Boundaries

- **Zero-Dependency Stdio MCP (`mcp_server.py`)**: Speaks NDJSON JSON-RPC 2.0 over `stdin`/`stdout` with `stderr`-only diagnostics (`warn=` callbacks). Never exposes `trust`, `untrust`, `rm`, `init`, `doctor`, `import`, or `export`; fails closed on untrusted repos for `rotless_warmup`, `local=True` writes, and locked `rotless_verify`/`rotless_supersede` operations; disables warmup efficacy writes under `--read-only`; and wraps retrieved memory/session bodies in per-call nonce fences.
- **Bidirectional Static-Rule Migration (`migrate.py`)**: `rotless import` defaults to dry-run (`--apply` to write through `vault.add_card`) and strips `<!-- rotless:begin -->...<!-- rotless:end -->` spans to prevent export/import loops. `rotless export` defaults to `stdout`, enforces fail-closed secret/workstation-path gates, and updates only fenced marker regions atomically on `-o <path>` (refusing unfenced overwrites unless `--append` or `--replace` is given).

## Anti-Rot Lifecycle

1. **Pre-create duplicate guard** warns when active card titles overlap above threshold.
2. **`verify` & Efficacy Verdicts**: `verify` refreshes `verified_at` via SHA-256 CAS while refusing to silently clear expired `stale_after` bounds without explicit `--stale-after`, `--extend`, or `--clear-stale`. Optional `--verdict helped` updates both Markdown `verified_at` and local SQLite `card_efficacy.helped`, whereas `--verdict no_effect|hurt` updates SQLite telemetry only (leaving Markdown untouched and rejecting stale flags).
3. **`edit` & `archive`** support CAS-safe updates and clean archival (`archived` cards are excluded from `warmup`, demoted in `search`, and skipped by staleness checks).
4. **`supersede`** atomically updates old cards with SHA-256 CAS (`status: superseded`, `superseded_by: <id>`), demoting them (`0.4x`) in search and excluding them from `warmup`.
5. **`promote`** safely graduates personal global cards into `<repo>/.rotless/memories/` (fail-closed against secrets/workstation paths, dry-run by default).
6. **`anchors` & `priority`** attach repo-relative `path[::symbol]` code anchors (AST-verified for `.py`, word-boundary regex for other languages) and `pinned`/`high`/`normal`/`low` weights to cards.
7. **`stale_after`** marks time-bound notes expired on/after the configured UTC date.
8. **`rotless lint`** exits `1` on stale cards, drifted code anchors, leaked secrets, workstation paths in project cards, broken `superseded_by` links, invisible Unicode characters, or loose/symlinked file permissions; emits `--format github` annotations for PR CI; surfaces advisory warnings (without breaking `is_healthy`) for excessive `pinned` cards, `low_efficacy_warnings` (`hurt > helped` or high injections with `helped == 0`), and opt-in `ungrounded_cards` (`--check-ungrounded`); and provides `rotless lint --interactive` (`-i`) for CAS-safe TTY triage across stale, drifted, duplicate, and low-efficacy findings.
9. **Closed-Loop Distillation (`trace_audit.py` / `review.py`)**: Pairs repeated error clusters (`min_error_count = 2`) with same-session resolution turns (`1..6` turn lookahead), ranks paired clusters ahead of unpaired ones, and drafts `## Cue` / `## Lesson` / `## Evidence` bodies alongside structured `--json` fields.
