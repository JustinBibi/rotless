# Changelog

## 0.1.0 (2026-12-06)

- Initial public release of `rotless`: zero-dependency, offline-first, anti-rot local memory and cross-agent handoff CLI.
- Layered storage: global Markdown vault (`~/.local/share/rotless/memories`) + explicit `rotless trust` project overlays (`.rotless/memories`), indexed into a single disposable SQLite FTS5 store.
- Default-Deny repository trust model, bidirectional symlink confinement, upgraded secret redaction, fail-closed `--local` guard, and nonce-fenced untrusted snippet wrapping.
- Read/write connection separation (`connect_ro` 50ms timeout vs `connect_rw` with `PRAGMA user_version` migrations) and `<15ms` in-process `warmup`.
- Built-in 7-agent read-only `handoff` parsers and deterministic Top-5 `review` inbox.
- Tier 1 agent `init` adapters for Claude Code, Codex, Cursor, and Antigravity with Day-0 local session discovery.
