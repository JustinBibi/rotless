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

## Zero-Dependency Stdio MCP Server (`rotless mcp`)

Any MCP-compatible client (Claude Code, Codex, Cursor, Antigravity, etc.) can connect over newline-delimited stdio JSON-RPC 2.0 without installing third-party packages:

```bash
# Print copy-pasteable mcpServers JSON (read-only or full mode)
rotless mcp --print-config
rotless mcp --print-config --read-only --cwd /path/to/repo
```

### Exposed Tools & Annotations

| Tool | Mode | `readOnlyHint` | `destructiveHint` | `idempotentHint` | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `rotless_warmup` | Read | `true` | `false` | `true` | Fail-closed on untrusted repos; nonce-fenced output |
| `rotless_search` | Read | `true` | `false` | `true` | Supports `query`, `scope`, `tags`, `type`, `status`, `origin`, `since`, `expand` |
| `rotless_show` | Read | `true` | `false` | `true` | Displays metadata (including `Aliases:`) and nonce-fenced body |
| `rotless_handoff_list` | Read | `true` | `false` | `true` | 7-agent read-only session listing (`days`, `source`, `limit`) |
| `rotless_handoff_show` | Read | `true` | `false` | `true` | Hybrid summary / turn range wrapped in `session-log` nonce fence |
| `rotless_add` | Write | `false` | `false` | `false` | Rejects `local=True` on untrusted repos; enforces secret & duplicate guards |
| `rotless_verify` | Write | `false` | `false` | `true` | CAS `verified_at` refresh with expired `stale_after` guard |
| `rotless_supersede` | Write | `false` | `false` | `false` | Atomic CAS supersede; checks repo trust for project cards |

`trust`, `untrust`, `rm`, `init`, `doctor`, `import`, and `export` are intentionally excluded from MCP. Pass `--read-only` to expose only the 5 read-only tools.

## Static-Rule Migration & Diagnostics

- **Import static rules**: `rotless import CLAUDE.md [--split-level 2|3] [--local | --global]` previews splits on H2/H3 headings (ignoring `#` inside code fences and `<!-- rotless:begin -->...<!-- rotless:end -->` export blocks); pass `--apply` to write.
- **Export for teammates/CI**: `rotless export [--format agents-md|claude-md|markdown] [-o AGENTS.md] [--verified-only] [--include-global]` compiles active safe cards into a fenced `<!-- rotless:begin -->...<!-- rotless:end -->` block without touching surrounding hand-written documentation.
- **Infrastructure diagnostics**: `rotless doctor` audits `config.toml`, `0700`/`0600` permissions, SQLite `quick_check` & FTS5 consistency, orphaned trusted projects, Tier 1 hook binaries/templates, and session readability. `rotless doctor --fix --apply` repairs permissions, prunes orphaned projects, and rebuilds out-of-sync FTS5 without modifying third-party agent configs.
