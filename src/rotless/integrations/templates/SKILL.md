---
name: rotless
description: >-
  Local-first, anti-rot memory and cross-agent session handoff. Use when recalling
  project pitfalls, recording durable technical lessons, superseding outdated notes,
  distilling `rotless review --json` candidates, or handing off context across agents.
---

# `rotless` Memory & Cross-Agent Handoff

## Rules
1. Search before guessing (and **2-strike recall rule** — after 2 consecutive failures on the same error or environment issue, stop blind retries and search immediately): `rotless search "<topic>" --scope memory [--type pitfall] [--status stable] [--origin local] [--since 7d]` (or `--scope session` for raw troubleshooting history).
2. Record only high-signal durable lessons (never store secrets) using the **3-question admission gate**: skip anything already obvious from reading the code, require an actionable defensive check for next time, and name the concrete failure mode or shortcut it blocks. Use `rotless add "<concise lesson>" --tags "<tag1>,<tag2>" [--aliases "alt1,alt2"] [--anchors "src/path.py::Symbol"] [--priority high] --verified` with the `Cue – Lesson – Evidence` structure (`## Cue`, `## Lesson`, `## Evidence`).
3. Evolve, edit, archive, or re-verify outdated memories instead of piling duplicates:
   - Edit in-place: `rotless edit <id> --title "..." [--add-alias "alt"] --add-anchor "src/file.py" --verify`
   - Replace: `rotless supersede <old_id> "<updated truth>" --apply`
   - Archive obsolete notes cleanly: `rotless archive <id>`
   - Confirm or score efficacy: `rotless verify <id> [--verdict helped|no_effect|hurt]` (add `--extend 90` or `--clear-stale` if `stale_after` expired; record `helped`/`hurt` only when clearly isolated to that card—skip or use `no_effect` for bundled/confounded changes)
   - Share a personal card with the repo team: `rotless promote <id> --apply`
4. Conversational triage & distillation (when the user asks to review/clean up memories or responds to a `rotless hygiene nudge`):
   - **Fetch**: Run `rotless review --json [--project] [--source <agent>]` (inspect `cue`, `lesson`, `evidence`, `resolution_turn`, and inline redacted `similar_cards` previews) and optionally `rotless lint --json`.
   - **Polish & Compare**: Rewrite rough drafts into crisp 1–2 sentence `Cue – Lesson – Evidence` lessons. When `similar_cards` or `duplicate_candidates`/`low_efficacy_warnings` exist, show a brief side-by-side summary (*Existing card vs. New draft / Issue*) and recommend a concrete action per item (`approve global`, `save local`, `supersede <id>`, `archive`, `verify --verdict helped|hurt`, or `ignore`).
   - **Single-Turn Batch Closure**: Wait for one short confirmation (e.g. *"1 supersede, 2 local, 3 ignore"*), then execute all mutations in one pass (`rotless add ... --from-candidate <hash>`, `rotless supersede <old_id> ... --from-candidate <hash> --apply`, `rotless review --mark <hash> --action ignored`, `rotless archive <id>`, `rotless verify <id>`).
5. Resume context from other coding agents: `rotless handoff list` / `rotless handoff search "<query>"` / `rotless handoff show <id>`.
6. Check hygiene & infrastructure health: `rotless lint [--format github]` (`--fix --apply` for deterministic card/perm fixes) and `rotless doctor [--fix --apply]`.
7. Migrate static rule files cleanly: `rotless import <file> [--apply]` and `rotless export [-o AGENTS.md]`. For MCP-enabled clients, generate config via `rotless mcp --print-config [--read-only]`.
