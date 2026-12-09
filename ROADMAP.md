# `rotless` Roadmap

> Guiding principles: **0 runtime dependencies**, **100% offline & zero API keys by default**, **plain Markdown as source of truth**, **Default-Deny repository trust**, and **Fail-Closed local security**.

## Completed Milestones

- **`v0.1.0` — Foundation**: Layered global/project Markdown vaults, disposable SQLite FTS5 index, Default-Deny `rotless trust`, symlink confinement, credential redaction, nonce-fenced warmup, 7-agent read-only `handoff`, Top-5 `review` inbox, and Tier 1 `init` adapters (Claude Code, Codex, Cursor, Antigravity).
- **`v0.2.0` / `v0.2.1` — Hardening & Lifecycle**: Direct-disk warmup reads, exact-path auto-sync deletion detection, AND-first search folding, `verify` / `promote` / `lint --fix`, `llms.txt` onboarding, and PyPI Trusted Publishing.
- **`v0.3.0` — Core Loop & Anti-Rot 2.0**: `lint` security auditing (`leaked_secrets`, `workstation_paths`, `--format github`), `review` agent closure (`--mark`, `--from-candidate`, `--project`/`--source`, smart `[s]upersede`), `edit` / `archive`, zero-dependency code-anchor drift detection (`anchors`), context-aware `warmup` scoring (`priority`, `cwd`/anchors, `--git-diff`, Schema v2), and idempotent template refresh on `init`.
- **`v0.4.0` — Ecosystem, Migration & Diagnostics**: Zero-dependency stdio JSON-RPC 2.0 MCP server (`rotless mcp`, 5 read-only + 3 guarded write tools, `--read-only`, `--print-config`), bidirectional static-rule migration (`rotless import` / `rotless export` with loop-immune fenced markers), read-only & conservative `--fix` infrastructure diagnostics (`rotless doctor`), card `aliases` (Schema v3 with `1.5x` BM25 weight), and multi-dimensional `search` filters (`--type`, `--status`, `--origin local|project|global`, `--since`). Detailed specification: [`docs/plans/v0.4.0-plan.md`](docs/plans/v0.4.0-plan.md).

---

## Next Release: `v0.5.0` — Unified Local Knowledge & Optional Hybrid Retrieval

Goal: Make `rotless` a complete single-engine personal & team knowledge base—covering engineering memories, cross-agent sessions, and external Markdown collections—while preserving zero third-party runtime dependencies and offline-first defaults.

### 1. Read-Only External Knowledge Collections (`[collections]` / `--scope reference`)
- Mount arbitrary local Markdown directories read-only in `config.toml` (e.g., personal bookmarks, Obsidian vaults, team RFCs/wikis) without ever mutating source files.
- Reuse incremental content-hash sync, YAML frontmatter extraction (`title`, `tags`, `url`, `summary`), symlink confinement, and Nonce-Fenced retrieval output (`--scope reference` / `--collection <name>`).

### 2. Optional Hybrid Semantic Retrieval (Opt-in, Zero Third-Party Deps)
- Keep pure offline FTS5 + `aliases` as the zero-config default.
- Provide an opt-in, stdlib-only (`urllib.request`) HTTP embedding and optional rerank adapter configurable in `config.toml`:
  - **Local-first**: Native support for local OpenAI-compatible endpoints (Ollama, `llama.cpp`, LM Studio) for fully offline semantic search with zero API fees or rate limits.
  - **Cloud-compatible**: Optional support for Jina / OpenAI embedding and rerank endpoints with automatic offline fallback to FTS5.
- Combine FTS5 BM25 and vector similarity via Reciprocal Rank Fusion (RRF), layered with `rotless` anti-rot demotion (`stale`/`superseded` `0.4x`) and project/code-anchor boosts.

### 3. Session GC Whitelist Interop (`--protected-sessions`)
- Expose a read-only command/flag (e.g., `rotless ls --protected-sessions --json`) outputting all `source_session` references anchored by active memory cards, enabling external session garbage-collection scripts to preserve cited transcripts without coupling deletion logic into `rotless`.

---

## Later Backlog (`v0.6+`)

Items deferred to keep releases focused and reviewable:

- **Distillation & Interactive Cleanup**:
  - Pair error clusters with subsequent resolution/fix turns in `trace_audit.py`.
  - `rotless lint --interactive` TUI walkthrough for stale notes, drifted anchors, and duplicates.
- **Expanded Agent Ecosystem**:
  - Read-only Cursor local chat/composer session parser for `handoff` & `review`.
  - Additional `init` adapters (Gemini CLI, Windsurf, OpenCode, Cline) and lightweight `SessionEnd` / `Stop` sync hooks.
- **Cross-Platform Windows Support**:
  - Abstract POSIX `fcntl` locking in `fs_atomic.py` with `msvcrt` fallback, adapt permission/path checks, and add Windows runners to CI.

---

## Explicit Non-Goals

- Cloud sync, hosted vector databases, or required third-party API keys.
- Background daemon processes or network listeners.
- Auto-trusting third-party repositories or silently mutating unconfigured external agent configs.
