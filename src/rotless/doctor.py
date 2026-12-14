"""Read-only infrastructure diagnostics and conservative repairs for rotless."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import sqlite3
import stat
import tomllib
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import (
    RotlessConfig,
    find_unknown_config_keys,
    parse_collections_config,
    parse_memories_dir_config,
    parse_retrieval_config,
)
from .fs_atomic import file_lock, find_git_context, resolve_project_memories_dir
from .store import (
    SCHEMA_VERSION,
    connect_ro,
    connect_rw,
    get_embedding_coverage,
    list_registered_projects,
    remove_registered_project,
)
from .sync import run_sync

_TEMPLATE_DIR = Path(__file__).resolve().parent / "integrations" / "templates"


def _make_check(
    check_id: str,
    status: str,
    summary: str,
    *,
    details: dict[str, Any] | None = None,
    remediation: str = "",
) -> dict[str, Any]:
    return {
        "id": check_id,
        "status": status,
        "summary": summary,
        "details": details or {},
        "remediation": remediation,
    }


def _check_config(cfg: RotlessConfig) -> dict[str, Any]:
    p = cfg.config_path
    if p.is_symlink():
        return _make_check(
            "config",
            "fail",
            f"Config path is a symlink: {p}",
            details={"path": str(p)},
            remediation=f"Replace symlink {p} with a regular 0600 file or run 'rotless init -y'.",
        )
    if not p.exists():
        return _make_check(
            "config",
            "warn",
            f"Config file not found ({p}); using built-in defaults.",
            details={"path": str(p), "missing": True},
            remediation="Run 'rotless init -y' to create config.toml.",
        )
    try:
        raw = tomllib.loads(p.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return _make_check(
            "config",
            "fail",
            f"Failed reading or parsing {p}: {exc}",
            details={"path": str(p), "error": str(exc)},
            remediation=f"Fix invalid TOML syntax or permissions in {p}.",
        )
    unknown = find_unknown_config_keys(raw)
    if unknown:
        return _make_check(
            "config",
            "warn",
            f"Unknown config key(s) in {p}: {', '.join(unknown)}",
            details={"path": str(p), "unknown_keys": unknown},
            remediation=f"Remove or fix unknown key(s) in {p}.",
        )
    _, mem_warnings = parse_memories_dir_config(raw, cfg.data_dir / "memories")
    if mem_warnings:
        return _make_check(
            "config",
            "warn",
            "; ".join(mem_warnings),
            details={"path": str(p), "warnings": mem_warnings},
            remediation=f"Set [storage].memories_dir in {p} to an absolute (or ~) directory path.",
        )
    return _make_check("config", "pass", f"Valid config at {p}", details={"path": str(p)})


def _check_permissions(cfg: RotlessConfig) -> dict[str, Any]:
    targets: list[tuple[str, Path, int, bool]] = [
        ("data_dir", cfg.data_dir, 0o700, True),
        ("memories_dir", cfg.memories_dir, 0o700, True),
        ("config_dir", cfg.config_path.parent, 0o700, True),
        ("db_path", cfg.db_path, 0o600, False),
        ("db_wal", Path(f"{cfg.db_path}-wal"), 0o600, False),
        ("db_shm", Path(f"{cfg.db_path}-shm"), 0o600, False),
        ("config_path", cfg.config_path, 0o600, False),
    ]
    symlinks: list[dict[str, str]] = []
    not_dirs: list[dict[str, str]] = []
    loose: list[dict[str, str]] = []
    for label, path, max_mode, expect_dir in targets:
        if path.is_symlink():
            symlinks.append({"name": label, "path": str(path)})
            continue
        if not path.exists():
            continue
        if expect_dir and not path.is_dir():
            not_dirs.append({"name": label, "path": str(path)})
            continue
        if os.name != "posix":
            continue
        mode = stat.S_IMODE(path.stat().st_mode)
        if label == "memories_dir" and cfg.is_custom_memories_dir:
            # Custom decoupled memories_dir permits 0755 for Syncthing/Git; reject g+w/o+w and special bits.
            if mode & ~0o755:
                loose.append(
                    {
                        "name": label,
                        "path": str(path),
                        "mode": oct(mode),
                        "expected": oct(mode & 0o755),
                    }
                )
            continue
        if mode & ~max_mode:
            loose.append(
                {
                    "name": label,
                    "path": str(path),
                    "mode": oct(mode),
                    "expected": oct(max_mode),
                }
            )
    if symlinks:
        return _make_check(
            "permissions",
            "fail",
            f"Symlink detected on private rotless path(s): {', '.join(s['path'] for s in symlinks)}",
            details={"symlinks": symlinks, "loose": loose, "not_dirs": not_dirs},
            remediation="Remove symlinks from rotless vault/DB/config paths.",
        )
    if not_dirs:
        return _make_check(
            "permissions",
            "fail",
            f"Expected directory but found non-directory on rotless path(s): {', '.join(n['path'] for n in not_dirs)}",
            details={"symlinks": [], "loose": loose, "not_dirs": not_dirs},
            remediation="Remove or move the conflicting file and ensure the configured path is a directory.",
        )
    if loose:
        return _make_check(
            "permissions",
            "warn",
            f"{len(loose)} private path(s) have overly permissive file mode(s).",
            details={"symlinks": [], "loose": loose, "not_dirs": []},
            remediation="Run 'rotless doctor --fix --apply' to tighten permissions.",
        )
    return _make_check("permissions", "pass", "Private vault, DB, and config permissions are strict.")


def _check_sqlite_integrity(cfg: RotlessConfig) -> dict[str, Any]:
    dbp = cfg.db_path
    for cand in (dbp, Path(f"{dbp}-wal"), Path(f"{dbp}-shm")):
        if cand.is_symlink():
            return _make_check(
                "sqlite_integrity",
                "fail",
                f"Refusing symlink SQLite database file: {cand}",
                details={"path": str(cand), "corrupt": False, "symlink": True},
                remediation=f"Remove symlink {cand} and run 'rotless sync --force'.",
            )
    if not dbp.exists():
        return _make_check(
            "sqlite_integrity",
            "warn",
            f"SQLite index does not exist yet ({dbp}).",
            details={"path": str(dbp), "missing": True, "corrupt": False},
            remediation="Run 'rotless sync' to build the disposable SQLite index.",
        )
    conn = connect_ro(dbp, busy_timeout_ms=1000)
    if conn is None:
        return _make_check(
            "sqlite_integrity",
            "fail",
            f"Unable to open SQLite index read-only: {dbp}",
            details={"path": str(dbp), "corrupt": True},
            remediation="Run 'rotless doctor --fix --apply' to rebuild the disposable index.",
        )
    try:
        qc_row = conn.execute("PRAGMA quick_check").fetchone()
        qc_val = str(qc_row[0]) if qc_row else "error"
        if qc_val.lower() != "ok":
            return _make_check(
                "sqlite_integrity",
                "fail",
                f"SQLite PRAGMA quick_check failed: {qc_val}",
                details={"path": str(dbp), "corrupt": True, "quick_check": qc_val},
                remediation="Run 'rotless doctor --fix --apply' to rebuild the disposable index.",
            )
        user_ver = int(conn.execute("PRAGMA user_version").fetchone()[0])
    except sqlite3.Error as exc:
        return _make_check(
            "sqlite_integrity",
            "fail",
            f"SQLite integrity check error: {exc}",
            details={"path": str(dbp), "corrupt": True, "error": str(exc)},
            remediation="Run 'rotless doctor --fix --apply' to rebuild the disposable index.",
        )
    finally:
        conn.close()

    if user_ver < SCHEMA_VERSION:
        return _make_check(
            "sqlite_integrity",
            "warn",
            f"SQLite schema user_version={user_ver} < {SCHEMA_VERSION}.",
            details={"path": str(dbp), "corrupt": False, "user_version": user_ver, "needs_migration": True},
            remediation="Run 'rotless doctor --fix --apply' or 'rotless sync' to upgrade schema.",
        )
    return _make_check(
        "sqlite_integrity",
        "pass",
        f"SQLite quick_check ok (schema v{user_ver}).",
        details={"path": str(dbp), "corrupt": False, "user_version": user_ver},
    )


def _check_fts_consistency(cfg: RotlessConfig, sqlite_check: dict[str, Any]) -> dict[str, Any]:
    if sqlite_check["details"].get("missing"):
        return _make_check("fts_consistency", "pass", "Skipped (SQLite index not created yet).")
    if sqlite_check["details"].get("corrupt") or sqlite_check["details"].get("symlink"):
        return _make_check(
            "fts_consistency",
            "fail",
            "Cannot verify FTS5 consistency because index.sqlite is unreadable or corrupt.",
            remediation="Run 'rotless doctor --fix --apply' to rebuild the disposable index.",
        )
    conn = connect_ro(cfg.db_path, busy_timeout_ms=1000)
    if conn is None:
        return _make_check(
            "fts_consistency",
            "fail",
            "Unable to open index.sqlite for FTS5 check.",
            remediation="Run 'rotless doctor --fix --apply' to rebuild the FTS5 index.",
        )
    try:
        chunks_count = int(conn.execute("SELECT COUNT(*) FROM chunks").fetchone()[0])
        fts_count = int(conn.execute("SELECT COUNT(*) FROM chunks_fts").fetchone()[0])
        orphan_fts = int(
            conn.execute("SELECT COUNT(*) FROM chunks_fts WHERE rowid NOT IN (SELECT chunk_id FROM chunks)").fetchone()[0]
        )
        missing_fts = int(
            conn.execute("SELECT COUNT(*) FROM chunks WHERE chunk_id NOT IN (SELECT rowid FROM chunks_fts)").fetchone()[0]
        )
    except sqlite3.Error as exc:
        return _make_check(
            "fts_consistency",
            "fail",
            f"FTS5 consistency query failed: {exc}",
            details={"error": str(exc)},
            remediation="Run 'rotless doctor --fix --apply' to rebuild the FTS5 index.",
        )
    finally:
        conn.close()

    details = {
        "chunks": chunks_count,
        "chunks_fts": fts_count,
        "orphan_fts": orphan_fts,
        "missing_fts": missing_fts,
    }
    if chunks_count != fts_count or orphan_fts > 0 or missing_fts > 0:
        return _make_check(
            "fts_consistency",
            "fail",
            f"FTS5 mismatch (chunks={chunks_count}, fts={fts_count}, orphan={orphan_fts}, missing={missing_fts}).",
            details=details,
            remediation="Run 'rotless doctor --fix --apply' to rebuild FTS5 via sync.",
        )
    return _make_check(
        "fts_consistency",
        "pass",
        f"FTS5 index in sync ({chunks_count} chunk(s)).",
        details=details,
    )


def _check_trusted_projects(cfg: RotlessConfig, sqlite_check: dict[str, Any]) -> dict[str, Any]:
    if sqlite_check["details"].get("missing") or sqlite_check["details"].get("corrupt") or sqlite_check["details"].get("symlink"):
        return _make_check("trusted_projects", "pass", "No readable registered_projects table yet.")
    conn = connect_ro(cfg.db_path, busy_timeout_ms=1000)
    if conn is None:
        return _make_check("trusted_projects", "pass", "No readable registered_projects table yet.")
    try:
        trusted = list_registered_projects(conn, trusted_only=True)
    except sqlite3.Error:
        return _make_check("trusted_projects", "pass", "registered_projects table unavailable.")
    finally:
        conn.close()

    orphaned: list[str] = []
    missing_mem_dirs: list[str] = []
    for proj in trusted:
        root_str = str(proj.get("project_root") or "")
        if not root_str:
            continue
        root_path = Path(root_str)
        try:
            exists = root_path.exists()
        except OSError:
            exists = False
        if not exists:
            orphaned.append(root_str)
        elif resolve_project_memories_dir(root_path) is None:
            missing_mem_dirs.append(root_str)

    details = {
        "trusted_count": len(trusted),
        "orphaned": orphaned,
        "missing_memories_dir": missing_mem_dirs,
    }
    if orphaned or missing_mem_dirs:
        parts: list[str] = []
        if orphaned:
            parts.append(f"{len(orphaned)} orphaned missing project(s)")
        if missing_mem_dirs:
            parts.append(f"{len(missing_mem_dirs)} missing/unsafe .rotless/memories")
        return _make_check(
            "trusted_projects",
            "warn",
            "; ".join(parts),
            details=details,
            remediation="Run 'rotless doctor --fix --apply' to prune orphaned projects.",
        )
    return _make_check(
        "trusted_projects",
        "pass",
        f"{len(trusted)} trusted project(s) verified on disk.",
        details=details,
    )


def _is_executable_command(cmd: str) -> tuple[bool, str]:
    try:
        parts = shlex.split(cmd)
    except ValueError as exc:
        return False, f"invalid shell quoting ({exc})"
    if not parts:
        return False, "empty command"
    exe = parts[0]
    if "/" in exe or "\\" in exe:
        p = Path(exe).expanduser()
        if not p.is_file():
            return False, f"binary not found: {exe}"
        if not os.access(p, os.X_OK):
            return False, f"binary not executable: {exe}"
        return True, exe
    if shutil.which(exe) is None:
        return False, f"executable not on PATH: {exe}"
    return True, exe


def _extract_hook_commands(agent: str, data: dict[str, Any]) -> list[str]:
    cmds: list[str] = []
    if agent in ("claude", "codex"):
        marker = f"warmup --format {agent}-hook"
        hooks = data.get("hooks") if isinstance(data.get("hooks"), dict) else {}
        ss = hooks.get("SessionStart") if isinstance(hooks.get("SessionStart"), list) else []
        for entry in ss:
            if not isinstance(entry, dict):
                continue
            for hook in entry.get("hooks") or []:
                if isinstance(hook, dict):
                    cmd = str(hook.get("command") or "")
                    if marker in cmd:
                        cmds.append(cmd)
    elif agent == "antigravity":
        rot = data.get("rotless") if isinstance(data.get("rotless"), dict) else {}
        ss = rot.get("SessionStart") if isinstance(rot.get("SessionStart"), list) else []
        for entry in ss:
            if isinstance(entry, dict):
                cmd = str(entry.get("command") or "")
                if "warmup --format agy-hook" in cmd:
                    cmds.append(cmd)
    return cmds


def _check_template_match(target: Path, template_name: str) -> str | None:
    if target.is_symlink():
        return f"symlinked template: {target}"
    if not target.is_file():
        return None
    try:
        expected = (_TEMPLATE_DIR / template_name).read_text(encoding="utf-8")
        actual = target.read_text(encoding="utf-8")
    except OSError as exc:
        return f"unreadable template {target}: {exc}"
    if actual != expected:
        return f"outdated template: {target}"
    return None


def _inspect_json_agent(
    agent: str,
    cfg_path: Path,
    skill_path: Path,
    broken_hooks: list[dict[str, str]],
    warnings: list[str],
) -> None:
    if cfg_path.is_symlink():
        warnings.append(f"{agent}: symlinked config {cfg_path}")
    elif cfg_path.exists():
        try:
            parsed = json.loads(cfg_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            warnings.append(f"{agent}: invalid JSON/JSONC in {cfg_path}")
            parsed = None
        if isinstance(parsed, dict):
            for cmd in _extract_hook_commands(agent, parsed):
                ok, reason = _is_executable_command(cmd)
                if not ok:
                    broken_hooks.append({"agent": agent, "path": str(cfg_path), "command": cmd, "reason": reason})
        elif parsed is not None:
            warnings.append(f"{agent}: unexpected non-object config in {cfg_path}")

    tpl_warn = _check_template_match(skill_path, "SKILL.md")
    if tpl_warn:
        warnings.append(f"{agent}: {tpl_warn}")


def _check_agent_integrations(home: Path, cwd: Path | None) -> dict[str, Any]:
    broken_hooks: list[dict[str, str]] = []
    warnings: list[str] = []
    detected: list[str] = []

    claude_dir = home / ".claude"
    if claude_dir.is_dir():
        detected.append("claude")
        _inspect_json_agent(
            "claude",
            claude_dir / "settings.json",
            claude_dir / "skills" / "rotless" / "SKILL.md",
            broken_hooks,
            warnings,
        )

    codex_dir = home / ".codex"
    if codex_dir.is_dir():
        detected.append("codex")
        _inspect_json_agent(
            "codex",
            codex_dir / "hooks.json",
            codex_dir / "skills" / "rotless" / "SKILL.md",
            broken_hooks,
            warnings,
        )

    gemini_root = home / ".gemini"
    agy_cfg_dir = gemini_root / "config"
    if agy_cfg_dir.is_dir() or (gemini_root / "antigravity").is_dir() or (gemini_root / "antigravity-cli").is_dir():
        detected.append("antigravity")
        _inspect_json_agent(
            "antigravity",
            agy_cfg_dir / "hooks.json",
            agy_cfg_dir / "skills" / "rotless" / "SKILL.md",
            broken_hooks,
            warnings,
        )

    git_ctx = find_git_context(cwd)
    if git_ctx is not None:
        repo_root = git_ctx[0]
        if (repo_root / ".cursor").is_dir() or (home / ".cursor").is_dir():
            detected.append("cursor")
            rule_warn = _check_template_match(repo_root / ".cursor" / "rules" / "rotless.mdc", "cursor_rule.mdc")
            if rule_warn:
                warnings.append(f"cursor: {rule_warn}")

    details = {"detected": detected, "broken_hooks": broken_hooks, "warnings": warnings}
    remediation = "Run 'rotless init -y' to refresh hooks and templates."
    if broken_hooks:
        first = broken_hooks[0]
        return _make_check(
            "agent_integrations",
            "fail",
            f"Broken hook binary in {first['agent']} ({first['reason']}).",
            details=details,
            remediation=remediation,
        )
    if warnings:
        return _make_check(
            "agent_integrations",
            "warn",
            "; ".join(warnings),
            details=details,
            remediation=remediation,
        )
    return _make_check(
        "agent_integrations",
        "pass",
        f"Tier 1 integrations healthy ({len(detected)} detected).",
        details=details,
    )


def _check_session_sources(home: Path, custom_home: bool) -> dict[str, Any]:
    if custom_home:
        opencode_db = home / ".local" / "share" / "opencode" / "opencode.db"
    else:
        xdg_data = os.environ.get("XDG_DATA_HOME", "").strip()
        opencode_base = Path(xdg_data).expanduser() if xdg_data else (home / ".local" / "share")
        opencode_db = opencode_base / "opencode" / "opencode.db"

    sources: list[tuple[str, Path]] = [
        ("claude-code", home / ".claude" / "projects"),
        ("codex", home / ".codex" / "sessions"),
        ("antigravity", home / ".gemini" / "antigravity"),
        ("antigravity-cli", home / ".gemini" / "antigravity-cli"),
        ("openclaw", home / ".openclaw" / "agents"),
        ("opencode", opencode_db),
        ("hermes", home / ".hermes" / "state.db"),
    ]
    detected: list[str] = []
    unreadable: list[dict[str, str]] = []
    for name, path in sources:
        if not path.exists():
            continue
        detected.append(name)
        try:
            if path.is_dir():
                with os.scandir(path) as it:
                    next(it, None)
            else:
                with open(path, "rb") as fh:
                    fh.read(1)
        except OSError as exc:
            unreadable.append({"source": name, "path": str(path), "error": str(exc)})

    details = {"detected": detected, "unreadable": unreadable}
    if unreadable:
        return _make_check(
            "session_sources",
            "warn",
            f"{len(unreadable)} detected session source(s) unreadable.",
            details=details,
            remediation="Check filesystem read permissions on the reported agent session path(s).",
        )
    return _make_check(
        "session_sources",
        "pass",
        f"{len(detected)} detected session source(s) readable.",
        details=details,
    )


def _check_collections(cfg: RotlessConfig) -> dict[str, Any]:
    config_warnings: list[str] = []
    unknown_keys: list[str] = []
    if cfg.config_path.is_file() and not cfg.config_path.is_symlink():
        try:
            raw = tomllib.loads(cfg.config_path.read_text(encoding="utf-8"))
            _, config_warnings = parse_collections_config(raw)
            unknown_keys = [k for k in find_unknown_config_keys(raw) if k.startswith("[collections.")]
        except (OSError, tomllib.TOMLDecodeError):
            pass

    symlinks: list[dict[str, str]] = []
    unreadable: list[dict[str, str]] = []
    for col in cfg.collections.values():
        if col.path.is_symlink():
            symlinks.append({"collection": col.name, "path": str(col.path)})
            continue
        if not col.path.exists():
            unreadable.append({"collection": col.name, "path": str(col.path), "reason": "path does not exist"})
            continue
        if not col.path.is_dir():
            unreadable.append({"collection": col.name, "path": str(col.path), "reason": "not a directory"})
            continue
        try:
            with os.scandir(col.path) as it:
                next(it, None)
        except OSError as exc:
            unreadable.append({"collection": col.name, "path": str(col.path), "reason": str(exc)})

    details = {
        "configured": sorted(cfg.collections),
        "symlinks": symlinks,
        "unreadable": unreadable,
        "config_warnings": config_warnings,
        "unknown_keys": unknown_keys,
    }
    if symlinks:
        return _make_check(
            "collections",
            "fail",
            f"Symlink detected on collection root(s): {', '.join(s['collection'] for s in symlinks)}",
            details=details,
            remediation="Point [collections.<name>].path to a real directory instead of a symlink.",
        )
    issues = len(unreadable) + len(config_warnings) + len(unknown_keys)
    if issues:
        parts: list[str] = []
        if unreadable:
            parts.append(f"{len(unreadable)} missing/unreadable collection path(s)")
        if config_warnings or unknown_keys:
            parts.append(f"{len(config_warnings) + len(unknown_keys)} invalid/unknown collection config item(s)")
        return _make_check(
            "collections",
            "warn",
            "; ".join(parts),
            details=details,
            remediation="Fix [collections.<name>] entries in config.toml.",
        )
    if not cfg.collections:
        return _make_check("collections", "pass", "No external collections configured.", details=details)
    return _make_check(
        "collections",
        "pass",
        f"{len(cfg.collections)} external collection(s) readable.",
        details=details,
    )


def _validate_rerank_warnings(ret: Any) -> list[str]:
    """Validate [retrieval.rerank] whenever enabled or base_url is configured (including on-demand --rerank)."""
    rk = ret.rerank
    if not (rk.enabled or rk.base_url.strip()):
        return []
    rk_warnings: list[str] = []
    parsed_rk = urllib.parse.urlparse(rk.base_url.strip())
    if parsed_rk.scheme.lower() not in ("http", "https") or not parsed_rk.netloc:
        rk_warnings.append(f"Invalid [retrieval.rerank].base_url: '{rk.base_url}'.")
    if not rk.model.strip():
        rk_warnings.append("[retrieval.rerank].model is empty.")
    if rk.api_key_env and not os.environ.get(rk.api_key_env, "").strip():
        rk_warnings.append(f"Rerank API key env var '{rk.api_key_env}' is not set.")
    return rk_warnings


def _check_retrieval(cfg: RotlessConfig, sqlite_check: dict[str, Any]) -> dict[str, Any]:
    ret = cfg.retrieval
    has_forbidden_key = ret.has_forbidden_api_key
    raw_warnings: list[str] = []
    if cfg.config_path.is_file() and not cfg.config_path.is_symlink():
        try:
            raw = tomllib.loads(cfg.config_path.read_text(encoding="utf-8"))
            _, raw_warnings, raw_errors = parse_retrieval_config(raw)
            if raw_errors:
                has_forbidden_key = True
        except (OSError, tomllib.TOMLDecodeError):
            pass

    if has_forbidden_key:
        return _make_check(
            "retrieval",
            "fail",
            "Forbidden raw 'api_key' detected in [retrieval*] config; only 'api_key_env' is permitted.",
            details={"mode": ret.mode, "has_forbidden_api_key": True},
            remediation="Remove raw 'api_key' from config.toml and use 'api_key_env' instead.",
        )

    rerank_warnings = _validate_rerank_warnings(ret)
    rerank_configured = bool(ret.rerank.enabled or ret.rerank.base_url.strip())

    if ret.mode != "hybrid":
        warnings = [*raw_warnings, *rerank_warnings]
        details: dict[str, Any] = {
            "mode": "fts",
            "rerank_enabled": ret.rerank.enabled,
            "rerank_configured": rerank_configured,
        }
        if ret.rerank.model.strip():
            details["rerank_model"] = ret.rerank.model.strip()
        if warnings:
            details["warnings"] = warnings
            return _make_check(
                "retrieval",
                "warn",
                "; ".join(warnings),
                details=details,
                remediation="Fix [retrieval] settings and api_key_env environment variables in config.toml.",
            )
        if rerank_configured:
            rk_state = "rerank enabled" if ret.rerank.enabled else "on-demand rerank configured"
            return _make_check(
                "retrieval",
                "pass",
                f"Offline FTS5 mode ({rk_state}: model={ret.rerank.model}).",
                details=details,
            )
        return _make_check(
            "retrieval",
            "pass",
            "Hybrid retrieval disabled; offline FTS5 mode.",
            details={"mode": "fts"},
        )

    warnings = [*raw_warnings, *rerank_warnings]
    emb = ret.embedding
    parsed_emb = urllib.parse.urlparse(emb.base_url.strip())
    if parsed_emb.scheme.lower() not in ("http", "https") or not parsed_emb.netloc:
        warnings.append(f"Invalid [retrieval.embedding].base_url: '{emb.base_url}'.")
    if emb.api_key_env and not os.environ.get(emb.api_key_env, "").strip():
        warnings.append(f"Embedding API key env var '{emb.api_key_env}' is not set.")

    embedded, eligible = 0, 0
    if not sqlite_check["details"].get("missing") and not sqlite_check["details"].get("corrupt") and not sqlite_check["details"].get("symlink"):
        conn = connect_ro(cfg.db_path, busy_timeout_ms=500)
        if conn is not None:
            try:
                embedded, eligible = get_embedding_coverage(conn, emb.model, ret.scopes)
            except sqlite3.Error:
                pass
            finally:
                conn.close()

    details = {
        "mode": "hybrid",
        "model": emb.model,
        "scopes": list(ret.scopes),
        "embedded_chunks": embedded,
        "eligible_chunks": eligible,
        "rerank_enabled": ret.rerank.enabled,
        "rerank_configured": rerank_configured,
        "warnings": warnings,
    }
    if warnings:
        return _make_check(
            "retrieval",
            "warn",
            f"Hybrid retrieval warnings ({embedded}/{eligible} chunks embedded): {'; '.join(warnings)}",
            details=details,
            remediation="Verify [retrieval] endpoint URLs and api_key_env environment variables.",
        )
    return _make_check(
        "retrieval",
        "pass",
        f"Hybrid retrieval configured (model={emb.model}, coverage={embedded}/{eligible} chunks).",
        details=details,
    )


def run_doctor(
    cfg: RotlessConfig,
    *,
    cwd: Path | None = None,
    home: Path | None = None,
) -> dict[str, Any]:
    """Run read-only infrastructure diagnostics across config, permissions, SQLite/FTS5, projects, and agents."""
    eff_home = home or Path.home()
    cfg_check = _check_config(cfg)
    perm_check = _check_permissions(cfg)
    sqlite_check = _check_sqlite_integrity(cfg)
    fts_check = _check_fts_consistency(cfg, sqlite_check)
    proj_check = _check_trusted_projects(cfg, sqlite_check)
    agent_check = _check_agent_integrations(eff_home, cwd)
    sess_check = _check_session_sources(eff_home, custom_home=home is not None)
    col_check = _check_collections(cfg)
    ret_check = _check_retrieval(cfg, sqlite_check)

    checks = [
        cfg_check,
        perm_check,
        sqlite_check,
        fts_check,
        proj_check,
        agent_check,
        sess_check,
        col_check,
        ret_check,
    ]
    fail_count = sum(1 for c in checks if c["status"] == "fail")
    warn_count = sum(1 for c in checks if c["status"] == "warn")
    pass_count = sum(1 for c in checks if c["status"] == "pass")
    return {
        "is_healthy": fail_count == 0,
        "fail_count": fail_count,
        "warn_count": warn_count,
        "pass_count": pass_count,
        "checks": checks,
    }


def _read_preserved_state(
    db_path: Path,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Best-effort preservation of registered_projects, review_state, and card_efficacy before rebuild."""
    conn = connect_ro(db_path, busy_timeout_ms=200)
    if conn is None:
        return [], [], []
    projects: list[dict[str, Any]] = []
    reviews: list[dict[str, Any]] = []
    efficacy: list[dict[str, Any]] = []
    try:
        try:
            projects = [dict(r) for r in conn.execute("SELECT * FROM registered_projects").fetchall()]
        except sqlite3.Error:
            pass
        try:
            reviews = [dict(r) for r in conn.execute("SELECT * FROM review_state").fetchall()]
        except sqlite3.Error:
            pass
        try:
            efficacy = [dict(r) for r in conn.execute("SELECT * FROM card_efficacy").fetchall()]
        except sqlite3.Error:
            pass
    finally:
        conn.close()
    return projects, reviews, efficacy


def _restore_preserved_state(
    db_path: Path,
    projects: list[dict[str, Any]],
    reviews: list[dict[str, Any]],
    efficacy: list[dict[str, Any]] | None = None,
) -> None:
    eff_rows = efficacy or []
    if not projects and not reviews and not eff_rows:
        return
    conn = connect_rw(db_path)
    try:
        for p in projects:
            try:
                conn.execute(
                    "INSERT OR IGNORE INTO registered_projects(project_root, repo_key, repo_name, trusted_at, last_seen_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (p["project_root"], p["repo_key"], p["repo_name"], p.get("trusted_at"), p["last_seen_at"]),
                )
            except (KeyError, TypeError, ValueError, sqlite3.Error):
                continue
        for r in reviews:
            try:
                conn.execute(
                    "INSERT OR IGNORE INTO review_state(candidate_hash, kind, action, decided_at, expires_at, target_doc_id) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        r["candidate_hash"],
                        r["kind"],
                        r["action"],
                        r["decided_at"],
                        r.get("expires_at") or "",
                        r.get("target_doc_id") or "",
                    ),
                )
            except (KeyError, TypeError, ValueError, sqlite3.Error):
                continue
        for e in eff_rows:
            try:
                conn.execute(
                    "INSERT OR IGNORE INTO card_efficacy("
                    "card_id, injections, last_injected_at, helped, no_effect, hurt, last_verdict, last_verdict_at"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        e["card_id"],
                        int(e.get("injections") or 0),
                        str(e.get("last_injected_at") or ""),
                        int(e.get("helped") or 0),
                        int(e.get("no_effect") or 0),
                        int(e.get("hurt") or 0),
                        str(e.get("last_verdict") or ""),
                        str(e.get("last_verdict_at") or ""),
                    ),
                )
            except (KeyError, TypeError, ValueError, sqlite3.Error):
                continue
        conn.commit()
    finally:
        conn.close()


def _unique_corrupt_backup_path(db_path: Path) -> Path:
    """Return a non-colliding <db_path>.corrupt.<YYYYMMDDTHHMMSSZ> path."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = Path(f"{db_path}.corrupt.{ts}")
    cand = base
    counter = 1
    while any(p.exists() or p.is_symlink() for p in (cand, Path(f"{cand}-wal"), Path(f"{cand}-shm"))):
        cand = Path(f"{base}.{counter}")
        counter += 1
    return cand


def _backup_corrupt_db(db_path: Path) -> Path:
    """Rename corrupt SQLite DB and any existing non-symlink WAL/SHM sidecars with 0600 mode."""
    backup_path = _unique_corrupt_backup_path(db_path)
    pairs = (
        (db_path, backup_path),
        (Path(f"{db_path}-wal"), Path(f"{backup_path}-wal")),
        (Path(f"{db_path}-shm"), Path(f"{backup_path}-shm")),
    )
    for src, dst in pairs:
        if src.exists() and not src.is_symlink():
            src.rename(dst)
            if os.name == "posix":
                os.chmod(dst, 0o600)
    return backup_path


def _prepare_corrupt_db_rebuild(db_path: Path, warnings: list[str]) -> Path:
    """Preserve readable state, back up corrupt SQLite files with 0600 mode, and restore state."""
    projects, reviews, efficacy = _read_preserved_state(db_path)
    backup_path = _backup_corrupt_db(db_path)
    if not projects and not reviews and not efficacy:
        warnings.append(
            f"Corrupt SQLite index backed up to {backup_path}; recovered 0 registered_projects "
            "and 0 review_state entries. Prior trust/review state could not be read and may "
            "require re-running 'rotless trust'."
        )
    elif not projects:
        warnings.append(
            f"Corrupt SQLite index backed up to {backup_path}; recovered 0 registered_projects "
            f"(preserved {len(reviews)} review_state, {len(efficacy)} card_efficacy). "
            "Prior repository trust could not be read and may require re-running 'rotless trust'."
        )
    _restore_preserved_state(db_path, projects, reviews, efficacy)
    return backup_path


def _clear_fts_tables(db_path: Path) -> bool:
    """Clear chunks_fts and chunks for 1:1 rebuild; return False if FTS5 shadow tables fail."""
    conn: sqlite3.Connection | None = None
    try:
        conn = connect_rw(db_path)
        # Clear orphaned FTS5/chunk rows so force sync rebuilds 1:1 from source docs.
        conn.execute("DELETE FROM chunks_fts")
        conn.execute("DELETE FROM chunks")
        conn.commit()
        return True
    except sqlite3.Error:
        if conn is not None:
            try:
                conn.rollback()
            except sqlite3.Error:
                pass
        return False
    finally:
        if conn is not None:
            conn.close()


def _plan_doctor_fixes(before: dict[str, Any], db_path: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Build deterministic fix list and execution plan from a read-only doctor report."""
    by_id = {c["id"]: c for c in before["checks"]}
    fixes: list[dict[str, Any]] = []

    perm_items = by_id["permissions"]["details"].get("loose") or []
    for item in perm_items:
        fixes.append(
            {
                "kind": "permission",
                "path": item["path"],
                "from_mode": item["mode"],
                "to_mode": item["expected"],
            }
        )

    orphaned_projects: list[str] = list(by_id["trusted_projects"]["details"].get("orphaned") or [])
    for proj_root in orphaned_projects:
        fixes.append({"kind": "prune_orphaned_project", "project_root": proj_root})

    sqlite_details = by_id["sqlite_integrity"]["details"]
    fts_failed = by_id["fts_consistency"]["status"] == "fail"
    db_is_symlink = bool(sqlite_details.get("symlink"))
    db_missing = bool(sqlite_details.get("missing"))
    db_corrupt = bool(sqlite_details.get("corrupt")) and not db_is_symlink
    needs_migration = bool(sqlite_details.get("needs_migration")) and not db_is_symlink and not db_missing

    needs_fts_rebuild = not db_is_symlink and not db_missing and not db_corrupt and fts_failed
    needs_schema_upgrade = not db_is_symlink and not db_missing and not db_corrupt and not fts_failed and needs_migration

    if db_corrupt:
        fixes.append({"kind": "rebuild_corrupt_sqlite", "path": str(db_path)})
    elif needs_fts_rebuild:
        fixes.append({"kind": "rebuild_fts_index", "path": str(db_path)})
    elif needs_schema_upgrade:
        fixes.append({"kind": "upgrade_schema_index", "path": str(db_path)})

    plan = {
        "perm_items": perm_items,
        "orphaned_projects": orphaned_projects,
        "db_corrupt": db_corrupt,
        "needs_fts_rebuild": needs_fts_rebuild,
        "needs_schema_upgrade": needs_schema_upgrade,
    }
    return fixes, plan


def _apply_doctor_fixes_locked(
    cfg: RotlessConfig,
    plan: dict[str, Any],
    fixes: list[dict[str, Any]],
    warnings: list[str],
) -> None:
    """Apply all planned infrastructure fixes under a single sync lock window."""
    perm_items: list[dict[str, str]] = plan["perm_items"]
    orphaned_projects: list[str] = plan["orphaned_projects"]
    db_corrupt: bool = plan["db_corrupt"]
    needs_fts_rebuild: bool = plan["needs_fts_rebuild"]
    needs_schema_upgrade: bool = plan["needs_schema_upgrade"]

    if not (perm_items or orphaned_projects or db_corrupt or needs_fts_rebuild or needs_schema_upgrade):
        return

    with file_lock(cfg.sync_lock_path):
        for item in perm_items:
            target = Path(item["path"])
            if target.exists() and not target.is_symlink():
                os.chmod(target, int(item["expected"], 8))

        if orphaned_projects and cfg.db_path.is_file() and not cfg.db_path.is_symlink() and not db_corrupt:
            conn = connect_rw(cfg.db_path)
            try:
                for proj_root in orphaned_projects:
                    remove_registered_project(conn, proj_root)
                conn.commit()
            finally:
                conn.close()

        db_has_symlink = any(
            p.is_symlink() for p in (cfg.db_path, Path(f"{cfg.db_path}-wal"), Path(f"{cfg.db_path}-shm"))
        )
        if db_corrupt:
            if cfg.db_path.exists() and not db_has_symlink:
                backup_path = _prepare_corrupt_db_rebuild(cfg.db_path, warnings)
                for fix in fixes:
                    if fix["kind"] == "rebuild_corrupt_sqlite":
                        fix["backup_path"] = str(backup_path)
            if not db_has_symlink:
                run_sync(cfg, scope="all", force=True, lock_held=True)
        elif needs_fts_rebuild:
            if cfg.db_path.is_file() and not db_has_symlink and not _clear_fts_tables(cfg.db_path):
                backup_path = _prepare_corrupt_db_rebuild(cfg.db_path, warnings)
                for fix in fixes:
                    if fix["kind"] == "rebuild_fts_index":
                        fix["fallback"] = "rebuild_corrupt_sqlite"
                        fix["backup_path"] = str(backup_path)
            if not db_has_symlink:
                run_sync(cfg, scope="all", force=True, lock_held=True)
        elif needs_schema_upgrade:
            if not db_has_symlink:
                run_sync(cfg, scope="memory", force=False, lock_held=True)


def fix_doctor_issues(
    cfg: RotlessConfig,
    *,
    apply: bool = False,
    cwd: Path | None = None,
    home: Path | None = None,
) -> dict[str, Any]:
    """Plan or apply conservative infrastructure fixes (permissions, orphaned projects, FTS5/index rebuild)."""
    before = run_doctor(cfg, cwd=cwd, home=home)
    fixes, plan = _plan_doctor_fixes(before, cfg.db_path)
    warnings: list[str] = []

    if not apply:
        remaining = [c for c in before["checks"] if c["status"] != "pass"]
        return {
            "applied": False,
            "fix_count": len(fixes),
            "fixes": fixes,
            "warnings": warnings,
            "remaining_issues": remaining,
            "report": before,
        }

    _apply_doctor_fixes_locked(cfg, plan, fixes, warnings)

    after = run_doctor(cfg, cwd=cwd, home=home)
    remaining_after = [c for c in after["checks"] if c["status"] != "pass"]
    return {
        "applied": True,
        "fix_count": len(fixes),
        "fixes": fixes,
        "warnings": warnings,
        "remaining_issues": remaining_after,
        "report": after,
    }
