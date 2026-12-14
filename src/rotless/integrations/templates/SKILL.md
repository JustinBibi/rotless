---
name: rotless
description: >-
  Local-first, anti-rot memory and cross-agent session handoff. Use when recalling
  project pitfalls, recording durable technical lessons, superseding outdated notes,
  distilling `rotless review --json` candidates, or handing off context across agents.
---

# `rotless` Memory & Cross-Agent Handoff

## Rules
1. Search before guessing: `rotless search "<topic>" --scope memory [--type pitfall] [--status stable] [--origin local] [--since 7d]` (or filter-only without query text).
2. Record durable lessons (never store secrets): `rotless add "<concise lesson>" --tags "<tag1>,<tag2>" [--aliases "alt1,alt2"] [--anchors "src/path.py::Symbol"] [--priority high] --verified`. When distilling new cards, prefer the optional `Cue – Lesson – Evidence` structure (`## Cue` trigger/symptom, `## Lesson` actionable fix/check, `## Evidence` session or verification proof).
3. Evolve, edit, archive, or re-verify outdated memories instead of piling duplicates:
   - Edit in-place: `rotless edit <id> --title "..." [--add-alias "alt"] --add-anchor "src/file.py" --verify`
   - Replace: `rotless supersede <old_id> "<updated truth>" --apply`
   - Archive obsolete notes cleanly: `rotless archive <id>`
   - Confirm still valid: `rotless verify <id>` (add `--extend 90` or `--clear-stale` if `stale_after` expired)
   - Share a personal card with the repo team: `rotless promote <id> --apply`
4. Distill inbox candidates on user request: run `rotless review --json [--project] [--source <agent>]` (inspecting structured `cue`, `lesson`, `evidence`, and `resolution_turn` fields when paired), save with `rotless add ... --from-candidate <hash>` (or `rotless supersede ... --from-candidate <hash> --apply`), or dismiss with `rotless review --mark <hash> --action ignored`.
5. Resume context from other coding agents: `rotless handoff list` / `rotless handoff search "<query>"` / `rotless handoff show <id>`.
6. Check hygiene & infrastructure health: `rotless lint [--format github]` (`--fix --apply` for deterministic card/perm fixes) and `rotless doctor [--fix --apply]`.
7. Migrate static rule files cleanly: `rotless import <file> [--apply]` and `rotless export [-o AGENTS.md]`. For MCP-enabled clients, generate config via `rotless mcp --print-config [--read-only]`.
