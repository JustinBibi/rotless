# Coding Agent Integrations

`rotless` distinguishes two support tiers so hook mutations stay conservative and predictable:

## Tier 1 (`rotless init` Hook + Skill + `handoff`)

| Agent | Hook / Rule Target | Skill Target | Hook Output Format |
| :--- | :--- | :--- | :--- |
| **Claude Code** | `~/.claude/settings.json` (`hooks.SessionStart`) | `~/.claude/skills/rotless/SKILL.md` | `claude-hook` (`hookSpecificOutput.additionalContext`) |
| **Codex** | `~/.codex/hooks.json` (`hooks.SessionStart`) | `~/.codex/skills/rotless/SKILL.md` | `codex-hook` (`hookSpecificOutput.additionalContext`) |
| **Antigravity / `agy`** | `~/.gemini/config/hooks.json` (`rotless.SessionStart`) | `~/.gemini/config/skills/rotless/SKILL.md` | `agy-hook` (`additionalContext`) |
| **Cursor** | `<repo>/.cursor/rules/rotless.mdc` | Same file | Project rule (`rotless search` / `add`) |

### Safety Guarantees During `rotless init`

- **Dry-run preview**: `rotless init --dry-run` prints every file that would be touched without writing anything.
- **Idempotent template refresh**: Re-running `rotless init` after upgrading `rotless` updates outdated `SKILL.md` and `.cursor/rules/rotless.mdc` templates in-place without rewriting existing hooks or creating redundant `.bak` files.
- **Private `.bak` backups**: Existing JSON files are backed up with `0600` permissions before modification.
- **JSONC preservation**: If a config file contains comments or trailing commas that fail strict JSON parsing, `rotless` refuses to overwrite it (`status = "manual_required"`) and prints a copy-pasteable snippet instead.
- **No `$PWD` shell interpolation**: Generated hook commands invoke `<rotless_bin> warmup --format <fmt>` directly; `warmup` reads `cwd` from hook stdin JSON or `os.getcwd()` inside Python.
- **Clean removal**: `rotless init --uninstall` removes only `rotless` entries and leaves all other hooks and settings intact.

## Tier 2 (Read-Only `rotless handoff` & `review` Ingestion)

The following agents are supported strictly read-only for `rotless handoff` and `rotless review` without modifying their configuration files:

- **OpenCode** (`$XDG_DATA_HOME/opencode/opencode.db`)
- **OpenClaw** (`~/.openclaw/agents/*/sessions/*.jsonl`)
- **Hermes** (`~/.hermes/state.db`)
