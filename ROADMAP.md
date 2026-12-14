# `rotless` Roadmap

> Guiding principles: **0 runtime dependencies**, **100% offline & zero API keys by default**, **plain Markdown as source of truth**, **Default-Deny repository trust**, and **Fail-Closed local security**.

## Completed Milestones

- **`v0.1.0` — Foundation**: Layered global/project Markdown vaults, disposable SQLite FTS5 index, Default-Deny `rotless trust`, symlink confinement, credential redaction, nonce-fenced warmup, 7-agent read-only `handoff`, Top-5 `review` inbox, and Tier 1 `init` adapters (Claude Code, Codex, Cursor, Antigravity).
- **`v0.2.0` / `v0.2.1` — Hardening & Lifecycle**: Direct-disk warmup reads, exact-path auto-sync deletion detection, AND-first search folding, `verify` / `promote` / `lint --fix`, `llms.txt` onboarding, and PyPI Trusted Publishing.
- **`v0.3.0` — Core Loop & Anti-Rot 2.0**: `lint` security auditing (`leaked_secrets`, `workstation_paths`, `--format github`), `review` agent closure (`--mark`, `--from-candidate`, `--project`/`--source`, smart `[s]upersede`), `edit` / `archive`, zero-dependency code-anchor drift detection (`anchors`), context-aware `warmup` scoring (`priority`, `cwd`/anchors, `--git-diff`, Schema v2), and idempotent template refresh on `init`.
- **`v0.4.0` — Ecosystem, Migration & Diagnostics**: Zero-dependency stdio JSON-RPC 2.0 MCP server (`rotless mcp`, 5 read-only + 3 guarded write tools, `--read-only`, `--print-config`), bidirectional static-rule migration (`rotless import` / `rotless export` with loop-immune fenced markers), read-only & conservative `--fix` infrastructure diagnostics (`rotless doctor`), card `aliases` (Schema v3 with `1.5x` BM25 weight), and multi-dimensional `search` filters (`--type`, `--status`, `--origin local|project|global`, `--since`). Detailed specification: [`docs/plans/v0.4.0-plan.md`](docs/plans/v0.4.0-plan.md).
- **`v0.5.0` — Unified Local Knowledge & Optional Hybrid Retrieval**: Read-only external knowledge collections (`[collections]` / `--scope reference` / `--collection`, symlink-confined, `include_in_all = false` default, excluded from `warmup`/`maybe_auto_sync`), opt-in stdlib-only hybrid semantic retrieval (`Schema v4` `chunk_embeddings`, `embedder.py` + `retrieval.py` with RRF + `0.4x` anti-rot demotion + optional rerank + offline FTS5 fallback, `api_key_env`-only auth, non-loopback `redact_secrets`), and Session GC whitelist interop (`rotless ls --protected-sessions`). Detailed specification: [`docs/plans/v0.5.0-plan.md`](docs/plans/v0.5.0-plan.md).
- **`v0.5.1` — Hybrid Retrieval Ergonomics & Cloud Rate-Limit Resilience**: Per-batch SQLite embedding checkpoints (resume on backend outage or `Ctrl+C` exit `130`), sync-only bounded HTTP `429`/`502`/`503`/`504` retries with `Retry-After` (60s fast-fail cap) & inter-batch `batch_delay_ms` TPM pacing, optional asymmetric `document_task`/`query_task` hints, orthogonal `--rerank`/`--no-rerank` CLI & MCP `rerank` overrides (`fts` / `fts+rerank` / `hybrid` / `hybrid+rerank`), `doctor` on-demand rerank validation, and `status` reference/embedding coverage visibility. Detailed specification: [`docs/plans/v0.5.1-plan.md`](docs/plans/v0.5.1-plan.md).

---

## Next Minor: `v0.6.0` — Anti-Rot 3.0, Closed-Loop Distillation & Decoupled Vault Path

Detailed specification: [`docs/plans/v0.6.0-plan.md`](docs/plans/v0.6.0-plan.md).

- **Decoupled Vault Path (`[storage].memories_dir`)**: Configure global Markdown `memories_dir` independently of local runtime `data_dir` (`index.sqlite` / `.sync.lock`) without symlinks, safely unlocking Syncthing and private Git workflows with `0755`-compatible permission guardrails.
- **Distillation & Interactive Cleanup**:
  - Pair error clusters with subsequent resolution/fix turns in `trace_audit.py` and structure `review` drafts around a **Cue – Lesson – Evidence** triplet, aligning `llms.txt` and agent skill templates accordingly.
  - `rotless lint --interactive` stdlib TTY walkthrough across stale/unverified notes, drifted anchors, duplicates, and low-efficacy cards (CAS-safe actions plus confirmed `[d]elete`).
- **Memory Efficacy & Anti-Pollution (`Anti-Rot 3.0`)**:
  - Schema v5 local-only `card_efficacy` telemetry (`rotless verify --verdict helped|no_effect|hurt`, best-effort non-blocking warmup injection tracking, and gentle `-60` warmup demotion when `hurt > helped` without mutating Markdown prose on negative verdicts).
  - Advisory `lint` checks for high-injection/zero-impact or hurt-heavy cards (`low_efficacy_warnings`) and opt-in ungrounded cards (`--check-ungrounded` / `[lint].check_ungrounded`).

---

## Backlog (`v0.7+`)

Items deferred to keep releases focused and reviewable:

- **Zero-Dependency Standard Remote Sync (`rotless remote push|pull|sync|status`)**:
  - Explicit, opt-in Markdown-only sync layer (never invoked on the `warmup` hot path) supporting **S3-compatible** object stores via pure-stdlib AWS SigV4 (covering **Cloudflare R2** and self-hosted NAS **MinIO / Garage / RustFS**) and **WebDAV** via pure-stdlib HTTP/XML (for native Synology/QNAP/Nextcloud NAS setups).
  - Sync only global `memories/*.md` (never `index.sqlite`, `registered_projects`, or raw `sessions`), enforce `*_env`-only credentials and outbound `redact_secrets` fail-closed checks, and preserve non-destructive conflict copies via card UUID + SHA-256 / ETag checks.
- **Expanded Agent Ecosystem**:
  - Read-only Cursor local chat/composer session parser for `handoff` & `review`.
  - Additional `init` adapters (Gemini CLI, Windsurf, OpenCode, Cline) and lightweight `SessionEnd` / `Stop` sync hooks.
- **Cross-Platform Windows Support**:
  - Abstract POSIX `fcntl` locking in `fs_atomic.py` with `msvcrt` fallback, adapt permission/path checks, and add Windows runners to CI.

---

## Explicit Non-Goals

- Managed cloud memory SaaS, hosted vector databases, always-on cloud sync, or required third-party API keys.
- Remote-as-primary storage or running SQLite over network filesystems (SMB/NFS) on the `warmup` hot path.
- Background daemon processes or network listeners.
- Auto-trusting third-party repositories or silently mutating unconfigured external agent configs.
