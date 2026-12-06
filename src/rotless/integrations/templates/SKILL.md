---
name: rotless
description: >-
  Local-first, anti-rot memory and cross-agent session handoff. Use when recalling
  project pitfalls, recording durable technical lessons, superseding outdated notes,
  distilling `rotless review --json` candidates, or handing off context across agents.
---

# `rotless` Memory & Cross-Agent Handoff

## Rules
1. Search before guessing: `rotless search "<topic>" --scope memory`
2. Record durable lessons (never store secrets): `rotless add "<concise lesson>" --tags "<tag1>,<tag2>" --verified`
3. Evolve or re-verify outdated memories instead of piling duplicates:
   - Replace: `rotless supersede <old_id> "<updated truth>" --apply`
   - Confirm still valid: `rotless verify <id>` (add `--extend 90` or `--clear-stale` if `stale_after` expired)
   - Share a personal card with the repo team: `rotless promote <id> --apply`
4. Distill inbox candidates on user request: run `rotless review --json`, rewrite high-signal candidates into crisp technical notes, and save via `rotless add`.
5. Resume context from other coding agents: `rotless handoff list` / `rotless handoff search "<query>"` / `rotless handoff show <id>`.
6. Check and repair memory hygiene in CI or before release: `rotless lint` (preview fixes with `rotless lint --fix`, apply with `--apply`).
