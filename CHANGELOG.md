# Changelog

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
