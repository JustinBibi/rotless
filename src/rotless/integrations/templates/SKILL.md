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
3. Evolve outdated memories instead of piling duplicates: `rotless supersede <old_id> "<updated truth>" --apply`
4. Distill inbox candidates on user request: run `rotless review --json`, rewrite high-signal candidates into crisp technical notes, and save via `rotless add`.
5. Resume context from other coding agents: `rotless handoff list` / `rotless handoff search "<query>"` / `rotless handoff show <id>`.
6. Check memory hygiene in CI or before release: `rotless lint`.
