# Agent-Native Triage Loop & Optional Static Health Report

> Status: **Implemented (Workstreams 1–3; Workstream 4 Deferred)**  
> Priority: **P0 (High)** for Workstreams 1–3 (Agent-Native Triage Loop — small effort, highest daily UX ROI; candidate for `v0.6.1`); **P2 (Low)** for Workstream 4 (Optional Static `rotless report` HTML snapshot — defer until Workstreams 1–3 are validated).

---

## 1. Problem Statement & Design Direction

In `v0.6.0`, `rotless` already automates the daily read/write loop via `SessionStart` hooks (`warmup`), `SKILL.md` / `.cursor/rules/rotless.mdc`, and `rotless mcp`. However, the remaining human-in-the-loop governance touchpoints (`rotless review` and `rotless lint -i`) still exhibit three CLI friction points:

1. **Passive discovery**: Because `rotless` runs silently in the background, users frequently forget to run `rotless review` or `rotless lint` for weeks.
2. **Blind `supersede` selection**: Interactive `[s]upersede` only displays similar cards' `doc_id` and `title`, forcing users to open a second terminal to run `rotless show <id>` before deciding whether to replace an existing card.
3. **Editor context-switching**: Polishing rough candidate drafts in terminal requires hopping into `$EDITOR` per card and returning to pick global vs. local scope.

**Chosen Direction (Agent-Native Triage over Interactive Web UI)**:
- Keep **0 runtime dependencies**, **0 background daemons**, and **0 local network listeners** (no `localhost` web server or frontend build chain).
- Route review and cleanup interactions directly through the Coding Agent chat interface the user already has open, closing the remaining data-enrichment and workflow-prompt gaps.
- Keep visual reporting strictly optional and read-only (static self-contained HTML snapshot, P2).

---

## 2. Priority Evaluation (Relative to `v0.7+` Backlog)

| Item | Priority | Effort | Impact | Rationale |
| :--- | :--- | :--- | :--- | :--- |
| **Agent-Native Triage Loop** (Workstreams 1–3) | **P0** | Small (~1–2 days) | High (every active user) | Directly removes the top 3 daily UX bottlenecks while reusing existing `--json`, `--from-candidate`, and `--mark` plumbing. |
| **Remote Sync (`rotless remote`)** | **P1** | Large | Medium (multi-machine users) | High value for multi-device setups, but `[storage].memories_dir` + Syncthing/Git already unblocks most users today. |
| **Expanded Agent Ecosystem** | **P1** | Medium | Medium | Steady ecosystem growth; can ship incrementally alongside or after triage polish. |
| **Windows Support** | **P2** | Medium | Segment-specific | Important for reach, lower urgency for macOS/Linux core users. |
| **Static HTML Health Report (`rotless report`)** | **P2** | Small–Medium | Medium (observability) | Useful for visualizing `card_efficacy`, `lint` health, and `warmup` budget slices, but non-blocking once Agent-Native Triage is smooth. |

---

## 3. Workstream 1 (`P0`): Enrich `rotless review --json` with Inline `similar_cards`

### 3.1 Motivation
Currently, `rotless review --json` returns only the raw `ReviewCandidate` list. To avoid blind supersedes or duplicates, an agent must issue extra `rotless search` and `rotless show` calls per candidate.

### 3.2 Specification (`review.py`)
- Reuse `_suggest_supersede_targets(cfg, cand)` when building `--json` items (up to 3 matches per candidate):
  - First query `find_similar_memories(conn, cand.title, cand.body, limit=3)` for title-overlap matches (keeping `add_card`'s strict `DuplicateCardError` thresholds unchanged).
  - If fewer than 3 matches are found, backfill active non-demoted memories via `search_fts(..., scope="memory")` labeled `reason: "content overlap"` so rough conversational candidate titles still surface relevant existing cards.
- Attach a `similar_cards` array to each item in `review --json`:
  ```json
  {
    "doc_id": "7e9c2a1b",
    "card_id": "7e9c2a1b-...",
    "title": "Keep read-only SQLite warmup free of WAL DDL",
    "origin": "global",
    "reason": "title match/overlap (0.80)",
    "body_preview": "<redacted, invisible-unicode-stripped preview <= 400 chars>"
  }
  ```
- **Security invariant**: Stitch `body_preview` from indexed SQLite chunks (avoiding untrusted disk paths), apply `redact_secrets` and `strip_invisible_unicode`, truncate to `<= 400` chars, and preserve the top-level `trust_notice` treating session excerpts strictly as untrusted data.
- **Interactive CLI bonus**: In interactive `[s]upersede`, print a 1-line snippet under each suggested match and accept `v <num>` to inspect the full redacted preview before deciding.

---

## 4. Workstream 2 (`P0`): Conversational Triage Protocol in Agent Templates

### 4.1 Specification (`integrations/templates/SKILL.md`, `cursor_rule.mdc`, `llms.txt`)
Upgrade the existing `review` and `lint` instructions from bare CLI syntax into a concise 3-step conversational triage SOP (CLI-first via `--json`, without expanding MCP tool surface):

1. **Fetch & Inspect**: When the user asks to review, distill, or clean up memories (or responds to a warmup nudge), run `rotless review --json [--project]` and optionally `rotless lint --json`.
2. **Polish & Compare Before Writing**:
   - Rewrite rough `Cue – Lesson – Evidence` drafts into crisp, actionable 1–2 sentence lessons.
   - When `similar_cards` (from `review --json`) or `duplicate_candidates` / `low_efficacy_warnings` (from `lint --json`) are present, show a concise side-by-side summary (*Existing card vs. New draft / Issue*) and propose a concrete recommended action per item (`approve global`, `save local`, `supersede <id>`, `archive`, `verify --verdict helped|hurt`, or `ignore`).
3. **Single-Turn Batch Closure**: Wait for one short natural-language confirmation from the user (e.g., *"1 supersede, 2 local, 3 ignore"*), then execute all corresponding non-interactive CLI/MCP mutations (`add --from-candidate`, `supersede --from-candidate --apply`, `review --mark`, `archive`, `verify`) in one pass.

Keep `cursor_rule.mdc` (`alwaysApply: true`) token-frugal by adding a single concise triage line while placing the full 3-step SOP in `SKILL.md` and `llms.txt`. Users receive updated templates automatically via the existing idempotent `rotless init` refresh.

---

## 5. Workstream 3 (`P0`): Cooldown-Gated `warmup` Hygiene Nudge

### 5.1 Architecture & Latency Invariants
- Must preserve `<15ms` in-process `warmup` p95 latency and zero blocking writes.
- Must **not** run full `trace_audit` session scanning or disk-walking `lint` on the `warmup` hot path.

### 5.2 Specification (`config.py`, `warmup.py`, `store/state.py`)
- Add opt-out configuration under `[warmup]` in `config.toml`:
  - `nudge_enabled = true`
  - `nudge_cooldown_days = 3` (minimum interval between nudges)
  - `nudge_min_issues = 2` (minimum actionable count before emitting)
- **Fast-path signal check (SQLite-only, `<1ms`)**:
  - Read `last_nudge_at` from `sync_meta`. If within `nudge_cooldown_days` (or `explain=True`), skip immediately.
  - Count lightweight SQLite-indexed signals without touching Markdown files:
    - Expired active cards (`stale_after != '' AND stale_after < today`),
    - Low-efficacy active cards from `card_efficacy` (`hurt > helped` or `injections >= min_efficacy_injections AND helped == 0`),
    - Cached `pending_review_count` written to `sync_meta` whenever `review` runs,
    - Zero-cost `unreviewed_sessions` count (`documents` where `scope = 'session'` and `updated_at > last_review_at`; counts as `1` review-needed signal when `>= 5` and cached `pending_review_count == 0`).
- **Delivery**:
  - If total signals `>= nudge_min_issues`, emit a single short non-intrusive notice:
    - In hook formats (`claude-hook`, `codex-hook`, `agy-hook`), append 1 line outside the nonce-fenced card blocks in `additionalContext` (emitted even when 0 cards matched) so the agent can mention it once to the user.
    - In CLI `text` format, print the 1-line notice to `stderr`.
  - Update `last_nudge_at` via the same best-effort 20ms WAL write path used by `record_warmup_injections` (silently ignored on lock/RO errors).

---

## 6. Workstream 4 (`P2`, Deferred): Static Single-File HTML Snapshot (`rotless report`)

Deferred until Workstreams 1–3 are shipped and validated in daily use.

- **Form**: `rotless report [--local] [-o PATH] [--open]` — pure stdlib generates a single self-contained offline HTML file (inline CSS + minimal vanilla JS, zero external CDN/fonts, `0600` permissions by default at `~/.local/share/rotless/report.html`).
- **Focused Views (Read-Only Observability)**:
  1. **Anti-Rot Health**: Breakdown of `stable`/`stale`/`superseded`/`archived`, `drifted_anchors`, `duplicate_candidates`, `ungrounded_cards`.
  2. **Efficacy ROI**: `card_efficacy` leaderboard (`injections` vs. `helped`/`no_effect`/`hurt`), highlighting high-ROI cards and high-injection zero-helped "zombie" cards.
  3. **Warmup Budget Breakdown**: Visual bar of `warmup --explain` character budget allocation and scoring factors.
  4. **Zero-Server "Semi-Interactive" Helper**: Multi-select checkboxes on flagged cards that assemble a single copyable CLI command (e.g., `rotless archive id1 && rotless archive id2`) without opening any local port or mutating files from the browser.
- **Bonus**: `rotless report --local -o rotless-report.html` can be uploaded directly as a GitHub Actions CI artifact.

---

## 7. Verification Plan (When Implementing Workstreams 1–3)

- `tests/test_review.py`: Verify `review --json` includes redacted `similar_cards` with bounded `body_preview` and respects `trust_notice`.
- `tests/test_warmup.py`: Verify cooldown gating, `nudge_enabled = false` opt-out, `--explain` suppression, lock-safe `last_nudge_at` update, and `<15ms` latency via `benchmarks/bench_warmup.py`.
- `tests/test_integrations.py`: Verify idempotent `rotless init` refreshes `SKILL.md` / `cursor_rule.mdc` cleanly.
