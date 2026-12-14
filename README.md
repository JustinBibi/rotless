# `rotless`

**Zero-key, anti-rot local memory & cross-agent handoff CLI.**

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

`rotless` keeps your coding agents (**Claude Code**, **Codex**, **Cursor**, **Antigravity**, and read-only session handoff for **OpenCode**, **OpenClaw**, and **Hermes**) grounded in clean, versionable Markdown memory—without cloud uploads, daemon processes, or context rot.

---

## Why `rotless`?

`CLAUDE.md` and `.cursorrules` are **static project handbooks**. After two weeks of debugging, ad-hoc notes pile up, contradict refactors, and silently waste context tokens. Cloud memory tools pull everything into remote vector stores and introduce privacy, latency, and API key friction.

| Capability | `CLAUDE.md` / Rules | Cloud Memory SaaS | `rotless` |
| :--- | :--- | :--- | :--- |
| **Source of truth** | Static repo file | Remote SaaS DB | **Plain Markdown** (global + `.rotless/memories/`) |
| **Anti-rot lifecycle** | Manual cleanup | Rare / opaque | **`supersede` + `stale_after` + CI `lint`** |
| **Cross-agent sharing** | Single tool | Plugin-dependent | **Shared memory + 7-agent read-only `handoff`** |
| **Network & API keys** | Local | Cloud upload + keys | **100% offline, 0 runtime deps, 0 API keys** |
| **Untrusted repo defense** | N/A | N/A | **Default-Deny `rotless trust` (like `direnv allow`)** |

---

## 60-Second Quickstart

```bash
# 1. Install (zero third-party runtime dependencies)
uv tool install rotless

# 2. Initialize vault, install Tier 1 hooks/skills, and scan existing local sessions
rotless init

# 3. Turn past debugging pain into verified cards in ~30 seconds
rotless review

# 4. Preview what your agents receive at SessionStart
rotless warmup --explain
```

### Upgrade

```bash
# PyPI install (also refreshes agent SKILL.md / Cursor rule templates)
uv tool upgrade rotless && rotless init -y

# Or if installed directly from GitHub
uv tool install --upgrade git+https://github.com/JustinBibi/rotless.git && rotless init -y
```

Your Markdown memories and `config.toml` remain untouched, and SQLite migrates automatically.

### Let Your Coding Agent Set Up & Operate `rotless`

Point any AI coding agent (Claude Code, Codex, Cursor, Antigravity, etc.) directly at [`llms.txt`](llms.txt):

```text
Read https://raw.githubusercontent.com/JustinBibi/rotless/main/llms.txt (or ./llms.txt) and set up rotless for this machine/repo.
```

---

## What a Memory Card Looks Like

Every memory lives as ordinary Markdown you can read, diff, or commit under `.rotless/memories/` (or a custom decoupled `[storage].memories_dir` for Syncthing / private Git while `index.sqlite` and `.sync.lock` stay isolated under `~/.local/share/rotless/`):

```markdown
---
id: "7e9c2a1b-4c5d-4e8f-9a10-112233445566"
title: "Keep read-only SQLite warmup free of WAL DDL"
type: "learning"
tags: ["sqlite", "concurrency", "project:rotless"]
status: "stable"
created_at: "2026-12-06T08:00:00Z"
updated_at: "2026-12-06T08:00:00Z"
verified_at: "2026-12-06T08:00:00Z"
---

Open read-only warmup connections with `?mode=ro` URI and `PRAGMA query_only = ON`
instead of running `PRAGMA journal_mode = WAL` on every read, avoiding lock contention
when multiple coding agents start simultaneously.
```

---

## Security & Trust by Default

1. **Default-Deny Project Overlays**: Cloning a third-party repo with `.rotless/memories/*.md` never auto-injects into your agents. `warmup` emits a one-line stderr notice until you inspect and run `rotless trust`.
2. **Symlink Confinement**: Reads and atomic CAS writes reject symlinks and verify `realpath` containment inside the vault root.
3. **Credential Redaction & Fail-Closed `--local`**: Automatically redacts API keys, JWTs, bearer/basic tokens, and private keys; `rotless add --local` refuses writes containing secrets or workstation absolute paths.
4. **Nonce-Fenced Snippets**: `warmup` and `search` truncate bodies before wrapping in per-call `<untrusted-memory-{nonce}>` blocks and strip deceptive invisible Unicode/BiDi characters.
5. **Strict Permissions & Safe Undo**: Data/config directories default to `0700`, SQLite/configs/backups to `0600`, and `rotless init --uninstall` cleanly reverts agent edits.

---

## Reproducible Benchmarks

Measured on `Darwin arm64 | Python 3.11.14 | SQLite 3.50.4` (`scale=1000` global + `12` local cards, `seed=42`):

| Metric | Value |
| :--- | :--- |
| In-process `warmup` latency (p50 / p95) | `7.41 ms` / `8.61 ms` |
| End-to-end CLI wall-clock `warmup` (p50 / p95) | `65.12 ms` / `85.62 ms` |
| Context size (Naive full dump vs `rotless warmup`) | `25,632 chars` -> `2,448 chars` (`-90.4%`) |
| Stale/Superseded leakage @ Top-5 (Naive FTS5 vs `rotless`) | `40.0%` vs `0.0%` |
| SQLite index size | `1,208.0 KB` |

Reproduce locally:

```bash
python3 benchmarks/bench_warmup.py --seed 42 --scale 1000
```

See [benchmarks/README.md](benchmarks/README.md) for metric definitions and honest limitations.

---

## Command Reference

### Core
- `rotless init [--dry-run] [--uninstall] [-y]` — Initialize local config, install or refresh Tier 1 agent hooks/skills, and run Day-0 session discovery.
- `rotless review [--days 14] [--source <agent>] [--project [path]] [--mark <hash> --action ...] [--json]` — 30-second Top-5 memory inbox that pairs repeated error clusters with same-session fixes (`Cue – Lesson – Evidence` drafts), suggests smart supersedes, and supports non-interactive agent mark closure.
- `rotless add "<content>" --tags ... [--aliases ...] [--priority pinned|high|normal|low] [--anchors "path[::sym]"] [--from-candidate <hash>] [--local] [--verified]` (alias `create`) — Create a card with duplicate detection and instant SQLite indexing.
- `rotless search "[query]" [--scope memory|session|reference|all] [--collection NAME] [--tags ...] [--type ...] [--status ...] [--origin local|project|global] [--since 7d] [--all-chunks] [--no-hybrid] [--rerank | --no-rerank]` — Local FTS5 BM25 + alias + CJK search (with optional opt-in stdlib hybrid RRF and orthogonal per-query rerank across `fts`, `fts+rerank`, `hybrid`, and `hybrid+rerank` with graceful offline fallback), collapsed per doc by default, SQL-filtered, and anti-rot demotion.
- `rotless handoff {list|search|show}` — Read-only cross-agent session browser and hybrid summary renderer.
- `rotless status` (alias `stats`) — Single-screen overview of memories, sessions, reference collections, hybrid embedding coverage, trusted repos, lint health, and agents.

### Hygiene & Trust
- `rotless lint [--local] [--fix] [--apply] [-i | --interactive] [--check-ungrounded] [--format text|json|github] [--json]` — Audit stale cards, drifted code anchors, leaked secrets, project workstation paths, broken `superseded_by` links, invisible Unicode, excessive `pinned` cards, advisory `low_efficacy_warnings` / opt-in `ungrounded_cards`, and file permissions (exits `1` when unhealthy; `-i` launches CAS-safe interactive triage).
- `rotless doctor [--fix] [--apply] [--json]` — Read-only infrastructure diagnostics across `config.toml`, permissions/symlinks (supporting `0755` on decoupled `[storage].memories_dir` while blocking `g+w`/`o+w`), SQLite `quick_check` & FTS5 consistency, orphaned trusted projects, Tier 1 hook binaries/templates, session readability, external `[collections]`, and `[retrieval]` config/coverage (`--fix --apply` repairs permissions, orphaned projects, and FTS5 sync).
- `rotless edit <id> [--title ...] [--add-tag ...] [--add-alias ...] [--anchors ...] [--priority ...] [--verify]` — Edit a card via `$EDITOR` or non-interactive flags with CAS and instant SQLite sync.
- `rotless archive <id> [--unarchive]` — Transition a card between `stable` and `archived` via CAS.
- `rotless verify <id> [--stale-after DATE | --extend DAYS | --clear-stale] [--verdict helped|no_effect|hurt]` — Refresh `verified_at` via CAS and/or record local-only SQLite efficacy verdicts (`helped` updates Markdown + SQLite; `no_effect`/`hurt` updates SQLite only).
- `rotless supersede <old_id> ["new text" | --by <new_id>] [--from-candidate <hash>] [--apply]` — Atomically mark an older card superseded using SHA-256 CAS.
- `rotless promote <id> [--keep-global] [--apply]` — Safely graduate a personal global card into `<repo>/.rotless/memories/` (fail-closed, dry-run by default).
- `rotless trust [path] | --list` / `rotless untrust [path]` — Manage explicit trust for repository `.rotless/memories/` overlays.
- `rotless show <id>` (`get`) / `rotless ls [--scope memory|session|reference|all] [--collection NAME] [--protected-sessions [--include-archived]]` (`list`) / `rotless rm <id>` (`delete`) — Inspect, list (including external reference docs or disk-direct GC-protected session whitelists), or delete cards.

### Agent Hook, Migration & MCP
- `rotless warmup [--format text|claude-hook|codex-hook|agy-hook] [--git-diff | --no-git-diff] [--explain]` — Fast-path context-scored SessionStart warmup (`priority`, `type`, `cwd`/anchor relevance, `efficacy-hurt` demotion, fast drift badge, optional trusted-repo `--git-diff` boost; `--explain` skips injection telemetry).
- `rotless mcp [--read-only] [--cwd PATH] [--print-config]` — Zero-dependency stdio JSON-RPC 2.0 MCP server (5 read-only tools + 3 guarded write tools; `--print-config` outputs `mcpServers` JSON).
- `rotless import <file> [--split-level 2|3] [--local | --global] [--apply]` — Split static `CLAUDE.md`/`AGENTS.md`/`.cursorrules`/`.mdc` files into structured cards (dry-run by default, loop-immune against export markers).
- `rotless export [--format agents-md|claude-md|markdown] [-o PATH] [--verified-only] [--include-global] [--max-chars N]` — Compile active safe cards into fenced `<!-- rotless:begin -->...<!-- rotless:end -->` Markdown (`stdout` by default; preserves surrounding hand-written text on `-o`).
- `rotless sync [--scope memory|session|reference|all] [--collection NAME] [--no-embed] [--dry-run] [--force]` — Explicit incremental or full index rebuild (plus resilient per-batch checkpointed chunk embedding with bounded `429`/`5xx` retries and TPM pacing when `[retrieval].mode = "hybrid"`).

---

## Documentation

- [Agent Onboarding Guide (`llms.txt`)](llms.txt)
- [Architecture & Anti-Rot Design](docs/architecture.md)
- [Coding Agent Integrations](docs/agents.md)
- [Roadmap](ROADMAP.md)
- [Security Policy](SECURITY.md)
