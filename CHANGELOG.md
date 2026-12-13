# Changelog

## 0.5.0 (2026-12-13)

- **Read-Only External Knowledge Collections (`[collections]` / `--scope reference`)**: Added global-only `[collections.<name>]` configuration in `config.toml`, symlink-confined recursive Markdown scanner (`glob`/`ignore`, `max_files`, `max_bytes`, graceful frontmatter + H1/stem fallback), targeted `rotless sync --scope reference [--collection <name>]`, `--scope all` recall gated by `include_in_all = false` default, read-only `show`/`ls`, MCP `rotless_search`/`rotless_show` integration, Nonce-Fenced output, `warmup`/`maybe_auto_sync` exclusion, and `rotless doctor` `collections` diagnostics.
- **Optional Hybrid Semantic Retrieval (Opt-in, Zero Third-Party Deps)**: Upgraded SQLite `SCHEMA_VERSION` to `4` (`chunk_embeddings` with `ON DELETE CASCADE`, L2-normalized IEEE 754 `float32` BLOBs, `text_hash` vector cache reuse across re-syncs, and `connect_ro` backward compatibility on v1–v3 DBs). Added pure-stdlib `embedder.py` (`/v1/embeddings` and optional `/v1/rerank` via `urllib.request`, `api_key_env`-only auth rejecting raw `api_key`, non-loopback `redact_secrets` sanitization) and `retrieval.py` (RRF fusion + `0.4x` anti-rot demotion + optional rerank + silent offline FTS5 fallback), plus `--no-embed`, `--no-hybrid`, MCP `no_hybrid`, and `rotless doctor` `retrieval` diagnostics.
- **Session GC Whitelist Interop (`rotless ls --protected-sessions`)**: Added disk-direct session reference scanner (`collect_protected_sessions_detail`) supporting active-only vs `--include-archived`, deterministic `<agent>:<id>` parsing, line-oriented stdout for shell pipes, and `--json` output.

## 0.4.0 (2026-12-09)

- **Zero-Dependency Stdio MCP Server (`rotless mcp`)**: Added `src/rotless/mcp_server.py` speaking newline-delimited JSON-RPC 2.0 over stdio (`stderr`-only diagnostics, zero third-party deps) with strict argument/protocol validation, MCP tool annotations, 5 read-only tools (`rotless_warmup`, `rotless_search`, `rotless_show`, `rotless_handoff_list`, `rotless_handoff_show`), 3 guarded write tools (`rotless_add`, `rotless_verify`, `rotless_supersede`), `--read-only` gating, fail-closed untrusted-repo enforcement, full metadata & body nonce-fencing, and `--print-config` (with `--home`/`--cwd`/`--read-only` pass-through).
- **Bidirectional Static-Rule Migration (`rotless import` / `rotless export`)**: Added `src/rotless/migrate.py`. `rotless import <file>` defaults to dry-run (`--apply` to write through `vault.add_card`), splits H2/H3 Markdown headings safely while ignoring `#` in fenced code blocks and `<!-- rotless:begin -->...<!-- rotless:end -->` spans, strips `.mdc` frontmatter, and enforces duplicate and fail-closed project security gates. `rotless export` compiles active safe cards to `stdout` by default, preserves CRLF and closes truncated code fences under `--max-chars`, neutralizes embedded export markers, and updates only the fenced marker block atomically on `-o <path>`.
- **Infrastructure Diagnostics (`rotless doctor`)**: Added `src/rotless/doctor.py` for read-only health checks across `config.toml`, `0700`/`0600` permissions & symlinks, SQLite `PRAGMA quick_check`, FTS5 row consistency, orphaned `registered_projects`, Tier 1 hook binaries/templates, and session readability. Conservative `--fix --apply` executes under a single continuous `file_lock` to tighten permissions, prune orphaned projects, back up corrupt SQLite files to `0600` `.corrupt.<ts>` before rebuild with explicit state-loss warnings, and rebuild out-of-sync FTS5 without mutating external agent configs.
- **Card `aliases` & Schema v3**: Upgraded SQLite `SCHEMA_VERSION` to `3` (`documents.aliases` with backward-compatible `connect_ro` fallback), indexed `aliases` into `chunks_fts.tags` (`1.5x` BM25 weight) with zero FTS5 table rebuild, and wired `aliases` across `add`, `edit`, `show`, `promote`, `lint`, `search`, and MCP.
- **Multi-Dimensional `search` Filters & Worktree Ranking**: Added `--type`, `--status`, `--origin local|project|global`, and `--since <7d|24h|YYYY-MM-DD>` pushed into SQLite `WHERE` predicates before `LIMIT`, supporting filter-only searches without positional query text and in-place worktree deduplication that preserves rank order.

## 0.3.0 (2026-12-07)

- **Lint Security & CI Annotations**: `rotless lint` now audits all cards for unredacted `leaked_secrets` and project cards for `workstation_paths` (never auto-redacted by `--fix`), checks code anchors for drift (on project cards and global cards tagged `project:<repo>` for the active repo), warns when active `pinned` cards exceed `max_pinned_warning` (`5`), and supports `--format github` (`::error` / `::warning` annotations).
- **Agent Review Closure & Smart Supersede**: Added `rotless review --mark <hash> --action approved|ignored|superseded`, `--from-candidate <hash>` on `add` and `supersede`, `--source` and `--project` session filters on `review`, and automatic similar-card suggestions during interactive `[s]upersede`.
- **In-Place Edit & Archive Lifecycle**: Added `rotless edit <id>` (dual-mode `$EDITOR` or non-interactive field flags with CAS, fail-closed project security checks, and explicit `verified_at` policy) and `rotless archive <id> [--unarchive]`.
- **Code-Anchor Drift Detection**: Added zero-dependency `anchors` (`path[::symbol]`, AST-verified for `.py`, word-boundary regex for other languages) with symlink/traversal confinement in `src/rotless/anchors.py`.
- **Context-Aware Warmup Scoring & Schema v2**: Upgraded SQLite `SCHEMA_VERSION` to `2` (`anchors`, `priority` with backward-compatible `connect_ro` fallback and `migrate_schema`) and added deterministic `warmup` ranking (`priority`, card type, `cwd`/anchor relevance, fast path-drift `[anchor drifted]` badge, recency decay, and optional `--git-diff` / `[warmup].git_diff_boost` restricted to trusted repositories).
- **Idempotent Template Refresh on `init`**: `rotless init` now detects and updates outdated bundled `SKILL.md` and `cursor_rule.mdc` templates in-place without rewriting existing agent hooks.

## 0.2.1 (2026-12-06)

- **Lint & Verify Deadlock Fix**: `rotless lint` now skips `stale_notes` and `stale_verifications` checks on `superseded`/`deprecated`/`archived` cards so superseded verified cards no longer cause an unresolvable lint failure.
- **Project-Relative `source_ref` Handling**: `rotless add --local` now allows workstation paths that resolve inside the current git repository (which are safely relativized on write), and `rotless review` `[l]ocal-save` strips external historical `source_ref` paths while keeping content/title checks fail-closed.
- **`promote` Atomicity & Metadata Fidelity**: `rotless promote` now preserves custom frontmatter keys, refreshes `verified_at` when promoting a valid verified card, and rolls back newly written project files if a mid-operation CAS conflict occurs.
- **Exact-Path Auto-Sync Detection**: `maybe_auto_sync` now compares normalized file path sets and per-file `mtime` values so branch switches with identical file counts and older timestamps are reliably detected.
- **CLI Error Hygiene**: `rotless verify` and `rotless lint --fix --apply` now catch `CASConflictError` cleanly with exit code `2`.

## 0.2.0 (2026-12-06)

- **Warmup Body Fidelity & Speed**: Replaced unordered SQLite `GROUP_CONCAT` in `warmup` with metadata-first selection and confined Markdown disk reads (plus ordered overlap-stitching fallback), eliminating chunk overlap duplication and accelerating `warmup` at scale.
- **Auto-Sync Deletion Detection**: Fixed `maybe_auto_sync` to detect added, edited, and deleted files per trusted project overlay rather than comparing against global max mtime.
- **Search Precision & Folding**: Updated `rotless search` to collapse multi-chunk hits to the best chunk per document by default (`--all-chunks` to expand) and rank multi-term `AND` intersections ahead of `OR` fallback matches.
- **Review Fail-Closed Hardening**: Restored fail-closed secret/workstation-path checks and duplicate detection on `rotless review` `[l]ocal-save`, and added `[g]lobal` / `[l]ocal` / `[c]ancel` routing after `[e]dit`.
- **Anti-Rot Lifecycle CLI**: Added `rotless verify <id>` (with expired `stale_after` guard), `rotless promote <id>` (dry-run by default, fail-closed, Move or `--keep-global`), and `rotless lint --fix [--apply]` for deterministic permission, invisible Unicode, and valid `status_mismatch` repairs.
- **Agent Onboarding & Packaging**: Added root [`llms.txt`](llms.txt) agent quickstart guide, wheel build smoke tests in CI, and PyPI Trusted Publishing release workflow.

## 0.1.0 (2026-12-06)

- Initial public release of `rotless`: zero-dependency, offline-first, anti-rot local memory and cross-agent handoff CLI.
- Layered storage: global Markdown vault (`~/.local/share/rotless/memories`) + explicit `rotless trust` project overlays (`.rotless/memories`), indexed into a single disposable SQLite FTS5 store.
- Default-Deny repository trust model, bidirectional symlink confinement, upgraded secret redaction, fail-closed `--local` guard, and nonce-fenced untrusted snippet wrapping.
- Read/write connection separation (`connect_ro` 50ms timeout vs `connect_rw` with `PRAGMA user_version` migrations) and `<15ms` in-process `warmup`.
- Built-in 7-agent read-only `handoff` parsers and deterministic Top-5 `review` inbox.
- Tier 1 agent `init` adapters for Claude Code, Codex, Cursor, and Antigravity with Day-0 local session discovery.
