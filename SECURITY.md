# Security Policy

## Trust Model: Default-Deny Project Overlays

`rotless` supports layered project memories stored in `<repo>/.rotless/memories/*.md` so teams can share verified engineering lessons via Git. Because third-party repositories may contain malicious or adversarial Markdown instructions (indirect prompt injection) or Git symlinks pointing outside the repository:

1. **Untrusted repositories are never indexed or injected automatically.** Opening an untrusted repository triggers only a single-line notice on `stderr` and never reads card titles or bodies into agent context.
2. **Explicit opt-in via `rotless trust [path]`** (analogous to `direnv allow`) is required before `.rotless/memories/` is read by `warmup` or `sync`. Never run `rotless trust` on an untrusted repository without inspecting `.rotless/memories/*.md` first.
3. **Symlink confinement**: Both reads and writes reject symlinks and verify `realpath` containment within the allowed root directory.
4. **Nonce-fenced output & invisible Unicode stripping**: Memory snippets emitted by `warmup` and `search` are truncated before wrapping in per-invocation nonce-tagged XML fences, and invisible Unicode control / BiDi / Tag Block characters are stripped and flagged as security errors by `rotless lint`.
5. **Fail-closed local sharing**: `rotless add --local` refuses to write cards containing detected credentials or local machine absolute paths unless explicitly overridden.
6. **Zero network calls**: `rotless` v0.1 uses 100% local Python standard library execution with zero outbound telemetry or API calls.
7. **Strict local permissions**: Configuration and data directories are created with `0700`, and SQLite databases, config files, and hook backups are restricted to `0600`.

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories for the repository rather than opening a public issue. Include reproduction steps, affected version, and impact assessment.
