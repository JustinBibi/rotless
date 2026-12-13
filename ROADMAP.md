# `rotless` Roadmap

> Guiding principles: **0 runtime dependencies**, **100% offline & zero API keys by default**, **plain Markdown as source of truth**, **Default-Deny repository trust**, and **Fail-Closed local security**.

## Completed Milestones

- **`v0.1.0` — Foundation**: Layered global/project Markdown vaults, disposable SQLite FTS5 index, Default-Deny `rotless trust`, symlink confinement, credential redaction, nonce-fenced warmup, 7-agent read-only `handoff`, Top-5 `review` inbox, and Tier 1 `init` adapters (Claude Code, Codex, Cursor, Antigravity).
- **`v0.2.0` / `v0.2.1` — Hardening & Lifecycle**: Direct-disk warmup reads, exact-path auto-sync deletion detection, AND-first search folding, `verify` / `promote` / `lint --fix`, `llms.txt` onboarding, and PyPI Trusted Publishing.
- **`v0.3.0` — Core Loop & Anti-Rot 2.0**: `lint` security auditing (`leaked_secrets`, `workstation_paths`, `--format github`), `review` agent closure (`--mark`, `--from-candidate`, `--project`/`--source`, smart `[s]upersede`), `edit` / `archive`, zero-dependency code-anchor drift detection (`anchors`), context-aware `warmup` scoring (`priority`, `cwd`/anchors, `--git-diff`, Schema v2), and idempotent template refresh on `init`.
- **`v0.4.0` — Ecosystem, Migration & Diagnostics**: Zero-dependency stdio JSON-RPC 2.0 MCP server (`rotless mcp`, 5 read-only + 3 guarded write tools, `--read-only`, `--print-config`), bidirectional static-rule migration (`rotless import` / `rotless export` with loop-immune fenced markers), read-only & conservative `--fix` infrastructure diagnostics (`rotless doctor`), card `aliases` (Schema v3 with `1.5x` BM25 weight), and multi-dimensional `search` filters (`--type`, `--status`, `--origin local|project|global`, `--since`). Detailed specification: [`docs/plans/v0.4.0-plan.md`](docs/plans/v0.4.0-plan.md).
- **`v0.5.0` — Unified Local Knowledge & Optional Hybrid Retrieval**: Read-only external knowledge collections (`[collections]` / `--scope reference` / `--collection`, symlink-confined, `include_in_all = false` default, excluded from `warmup`/`maybe_auto_sync`), opt-in stdlib-only hybrid semantic retrieval (`Schema v4` `chunk_embeddings`, `embedder.py` + `retrieval.py` with RRF + `0.4x` anti-rot demotion + optional rerank + offline FTS5 fallback, `api_key_env`-only auth, non-loopback `redact_secrets`), and Session GC whitelist interop (`rotless ls --protected-sessions`). Detailed specification: [`docs/plans/v0.5.0-plan.md`](docs/plans/v0.5.0-plan.md).

---

## Next Patch: `v0.5.1` — Hybrid Retrieval Ergonomics & Cloud Rate-Limit Resilience

Focused follow-up to make cloud/hybrid embedding and reranking production-smooth without expanding dependencies:

- **Resilient Incremental Embedding Sync**: Per-batch SQLite commit (checkpoint/resume on interruption), bounded HTTP `429` (`Retry-After` / exponential backoff) handling, and optional inter-batch pacing for cloud TPM limits.
- **Per-Query Rerank Override**: Add `--rerank` / `--no-rerank` flags to `rotless search` (and `rerank` override on MCP `rotless_search`) so users can keep global reranking off for fast everyday queries and invoke it on demand when configured.

---

## Backlog (`v0.6+`)

Items deferred to keep releases focused and reviewable:

- **Distillation & Interactive Cleanup**:
  - Pair error clusters with subsequent resolution/fix turns in `trace_audit.py` and structure `review` drafts around a **Cue – Lesson – Evidence** triplet (trigger context, actionable check, session/turn evidence), aligning `llms.txt` and agent skill templates accordingly.
  - `rotless lint --interactive` TUI walkthrough for stale notes, drifted anchors, and duplicates.
- **Memory Efficacy & Anti-Pollution (`Anti-Rot 3.0`)**:
  - Lightweight, local-only efficacy feedback (e.g., `rotless verify --verdict helped|no_effect|hurt` and local SQLite warmup-injection vs. feedback tracking without mutating Markdown prose) to surface high-injection, zero-impact cards during `rotless lint`.
  - Optional `lint` quality checks for ungrounded cards (missing `source_session` / `anchors` evidence) to prevent low-signal context pollution while staying strictly offline and zero-dependency.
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
