"""Configuration paths, TOML loading, and strict local permission helpers."""

from __future__ import annotations

import math
import os
import re
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CONFIG_VERSION = 1

DEFAULT_CONFIG_TOML = """# ~/.config/rotless/config.toml
config_version = 1

[storage]
# Path precedence: --home > ROTLESS_HOME > data_dir > $XDG_DATA_HOME/rotless > ~/.local/share/rotless
# data_dir = "~/.local/share/rotless"
# Optional decoupled Markdown vault directory (absolute or ~ path; SQLite/locks stay in data_dir)
# memories_dir = "~/syncthing/rotless-memories"
session_ttl_days = 30
chunk_chars = 750
chunk_overlap = 120

[warmup]
enabled = true
max_chars = 2500
max_cards = 8
include_global_fallback = true   # Only cards explicitly tagged "global"
git_diff_boost = false
nudge_enabled = true
nudge_cooldown_days = 3
nudge_min_issues = 2

[review]
default_days = 14
max_items = 5

[lint]
duplicate_threshold = 0.65
max_pinned_warning = 5
min_efficacy_injections = 10
check_ungrounded = false
"""

_KNOWN_TOP_KEYS = frozenset({"config_version", "storage", "warmup", "review", "lint", "collections", "retrieval"})
_KNOWN_SECTION_KEYS: dict[str, frozenset[str]] = {
    "storage": frozenset({"data_dir", "memories_dir", "session_ttl_days", "chunk_chars", "chunk_overlap"}),
    "warmup": frozenset(
        {
            "enabled",
            "max_chars",
            "max_cards",
            "include_global_fallback",
            "git_diff_boost",
            "nudge_enabled",
            "nudge_cooldown_days",
            "nudge_min_issues",
        }
    ),
    "review": frozenset({"default_days", "max_items"}),
    "lint": frozenset({"duplicate_threshold", "max_pinned_warning", "min_efficacy_injections", "check_ungrounded"}),
    "retrieval": frozenset(
        {"mode", "scopes", "rrf_k", "fts_weight", "vector_weight", "max_vector_chunks", "embedding", "rerank"}
    ),
}
_KNOWN_EMBEDDING_KEYS = frozenset(
    {
        "provider",
        "base_url",
        "model",
        "api_key_env",
        "timeout_sec",
        "batch_size",
        "dimensions",
        "max_retries",
        "batch_delay_ms",
        "document_task",
        "query_task",
    }
)
_KNOWN_RERANK_KEYS = frozenset({"enabled", "base_url", "model", "api_key_env", "timeout_sec", "top_n"})
_VALID_RETRIEVAL_MODES = frozenset({"fts", "hybrid"})
_VALID_RETRIEVAL_SCOPES = frozenset({"memory", "session", "reference"})
_KNOWN_COLLECTION_KEYS = frozenset({"path", "glob", "ignore", "include_in_all", "max_files", "max_bytes"})
_COLLECTION_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
DEFAULT_COLLECTION_GLOB: tuple[str, ...] = ("**/*.md",)
DEFAULT_COLLECTION_IGNORE: tuple[str, ...] = (".obsidian/**", ".trash/**", ".git/**", "node_modules/**")


@dataclass(frozen=True)
class StorageConfig:
    """Storage and chunking parameters."""

    data_dir: str = ""
    memories_dir: str = ""
    session_ttl_days: int = 30
    chunk_chars: int = 750
    chunk_overlap: int = 120


@dataclass(frozen=True)
class WarmupConfig:
    """SessionStart warmup budget and fallback parameters."""

    enabled: bool = True
    max_chars: int = 2500
    max_cards: int = 8
    include_global_fallback: bool = True
    git_diff_boost: bool = False
    nudge_enabled: bool = True
    nudge_cooldown_days: int = 3
    nudge_min_issues: int = 2


@dataclass(frozen=True)
class ReviewConfig:
    """Memory review inbox parameters."""

    default_days: int = 14
    max_items: int = 5


@dataclass(frozen=True)
class LintConfig:
    """Anti-rot health linter thresholds."""

    duplicate_threshold: float = 0.65
    max_pinned_warning: int = 5
    min_efficacy_injections: int = 10
    check_ungrounded: bool = False


@dataclass(frozen=True)
class CollectionConfig:
    """Read-only external knowledge collection configuration."""

    name: str
    path: Path
    glob: tuple[str, ...] = DEFAULT_COLLECTION_GLOB
    ignore: tuple[str, ...] = DEFAULT_COLLECTION_IGNORE
    include_in_all: bool = False
    max_files: int = 5000
    max_bytes: int = 262144


@dataclass(frozen=True)
class EmbeddingConfig:
    """Optional OpenAI-compatible embedding endpoint configuration (env-var auth only)."""

    provider: str = "openai-compatible"
    base_url: str = "http://127.0.0.1:11434/v1"
    model: str = "nomic-embed-text"
    api_key_env: str = ""
    timeout_sec: float = 10.0
    batch_size: int = 32
    dimensions: int = 0
    max_retries: int = 3
    batch_delay_ms: int = 0
    document_task: str = ""
    query_task: str = ""
    has_forbidden_api_key: bool = False


@dataclass(frozen=True)
class RerankConfig:
    """Optional rerank endpoint configuration (env-var auth only)."""

    enabled: bool = False
    base_url: str = ""
    model: str = ""
    api_key_env: str = ""
    timeout_sec: float = 5.0
    top_n: int = 20
    has_forbidden_api_key: bool = False


@dataclass(frozen=True)
class RetrievalConfig:
    """Retrieval mode (offline FTS5 default vs opt-in hybrid RRF + optional rerank)."""

    mode: str = "fts"
    scopes: tuple[str, ...] = ("memory", "reference")
    rrf_k: int = 60
    fts_weight: float = 1.0
    vector_weight: float = 1.0
    max_vector_chunks: int = 20000
    embedding: EmbeddingConfig = field(default_factory=EmbeddingConfig)
    rerank: RerankConfig = field(default_factory=RerankConfig)
    has_forbidden_api_key: bool = False


@dataclass(frozen=True)
class RotlessConfig:
    """Resolved runtime configuration and filesystem paths."""

    config_version: int = CONFIG_VERSION
    config_path: Path = field(default_factory=lambda: Path.home() / ".config" / "rotless" / "config.toml")
    data_dir: Path = field(default_factory=lambda: Path.home() / ".local" / "share" / "rotless")
    storage: StorageConfig = field(default_factory=StorageConfig)
    warmup: WarmupConfig = field(default_factory=WarmupConfig)
    review: ReviewConfig = field(default_factory=ReviewConfig)
    lint: LintConfig = field(default_factory=LintConfig)
    collections: dict[str, CollectionConfig] = field(default_factory=dict)
    retrieval: RetrievalConfig = field(default_factory=RetrievalConfig)

    @property
    def included_collection_names(self) -> frozenset[str]:
        return frozenset(col.name for col in self.collections.values() if col.include_in_all)

    @property
    def is_custom_memories_dir(self) -> bool:
        raw = self.storage.memories_dir.strip()
        if not raw:
            return False
        return Path(raw).expanduser().is_absolute()

    @property
    def memories_dir(self) -> Path:
        raw = self.storage.memories_dir.strip()
        if raw:
            expanded = Path(raw).expanduser()
            if expanded.is_absolute():
                return expanded
        return self.data_dir / "memories"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "index.sqlite"

    @property
    def sync_lock_path(self) -> Path:
        return self.data_dir / ".sync.lock"

    @property
    def chunk_config_sig(self) -> str:
        return f"{self.storage.chunk_chars}:{self.storage.chunk_overlap}"


def _chmod_dir_nofollow(path: Path, mode: int) -> None:
    """Apply chmod to an existing non-symlink directory without symlink TOCTOU on POSIX."""
    if os.name == "posix" and hasattr(os, "fchmod"):
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(path), flags)
        except OSError as exc:
            if path.is_symlink():
                raise OSError(f"Refusing symlink directory: {path}") from exc
            raise
        try:
            os.fchmod(fd, mode)
        finally:
            os.close(fd)
        return
    if path.is_symlink():
        raise OSError(f"Refusing symlink directory: {path}")
    os.chmod(path, mode)


def ensure_private_dir(path: Path) -> Path:
    """Ensure directory exists with 0700 permissions, refusing symlinks."""
    if path.is_symlink():
        raise OSError(f"Refusing symlink directory: {path}")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    _chmod_dir_nofollow(path, 0o700)
    return path


def ensure_memories_dir(cfg: RotlessConfig) -> Path:
    """Ensure global memories_dir exists, refusing symlinks and preserving existing custom dir permissions."""
    mem_dir = cfg.memories_dir
    if mem_dir.is_symlink():
        raise OSError(f"Refusing symlink directory: {mem_dir}")
    if not cfg.is_custom_memories_dir:
        return ensure_private_dir(mem_dir)
    if mem_dir.exists():
        if not mem_dir.is_dir():
            raise OSError(f"Configured memories_dir is not a directory: {mem_dir}")
        return mem_dir
    mem_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    _chmod_dir_nofollow(mem_dir, 0o700)
    return mem_dir


def ensure_private_file(path: Path) -> None:
    """Restrict an existing regular file to 0600 permissions."""
    if path.exists() and not path.is_symlink() and path.is_file():
        os.chmod(path, 0o600)


def _resolve_config_path(home_override: str | Path | None = None) -> tuple[Path, Path | None]:
    """Return (config_path, forced_data_dir) honoring --home > ROTLESS_HOME > XDG."""
    if home_override:
        base = Path(str(home_override)).expanduser()
        return base / "config.toml", base
    env_home = os.environ.get("ROTLESS_HOME", "").strip()
    if env_home:
        base = Path(env_home).expanduser()
        return base / "config.toml", base
    xdg_cfg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    cfg_root = Path(xdg_cfg).expanduser() if xdg_cfg else (Path.home() / ".config")
    return cfg_root / "rotless" / "config.toml", None


def _default_data_dir() -> Path:
    xdg_data = os.environ.get("XDG_DATA_HOME", "").strip()
    data_root = Path(xdg_data).expanduser() if xdg_data else (Path.home() / ".local" / "share")
    return data_root / "rotless"


def find_unknown_config_keys(raw: dict[str, Any]) -> list[str]:
    """Return dotted names of unknown top-level or section keys in parsed config.toml."""
    unknown: list[str] = []
    for key, val in raw.items():
        if key not in _KNOWN_TOP_KEYS:
            unknown.append(str(key))
            continue
        if key == "collections" and isinstance(val, dict):
            for col_name, col_val in val.items():
                if isinstance(col_val, dict):
                    for sub_key in col_val:
                        if sub_key not in _KNOWN_COLLECTION_KEYS:
                            unknown.append(f"[collections.{col_name}].{sub_key}")
            continue
        if key == "retrieval" and isinstance(val, dict):
            allowed = _KNOWN_SECTION_KEYS["retrieval"]
            for sub_key, sub_val in val.items():
                if sub_key == "api_key":
                    continue
                if sub_key not in allowed:
                    unknown.append(f"[retrieval].{sub_key}")
                elif sub_key == "embedding" and isinstance(sub_val, dict):
                    for ek in sub_val:
                        if ek != "api_key" and ek not in _KNOWN_EMBEDDING_KEYS:
                            unknown.append(f"[retrieval.embedding].{ek}")
                elif sub_key == "rerank" and isinstance(sub_val, dict):
                    for rk in sub_val:
                        if rk != "api_key" and rk not in _KNOWN_RERANK_KEYS:
                            unknown.append(f"[retrieval.rerank].{rk}")
            continue
        if key in _KNOWN_SECTION_KEYS and isinstance(val, dict):
            allowed = _KNOWN_SECTION_KEYS[key]
            for sub_key in val:
                if sub_key not in allowed:
                    unknown.append(f"[{key}].{sub_key}")
    return unknown


def _parse_str_list_field(
    col_name: str,
    field_name: str,
    val: Any,
    default: tuple[str, ...],
    *,
    allow_empty: bool,
) -> tuple[tuple[str, ...] | None, str | None]:
    if val is None:
        return default, None
    if not isinstance(val, list) or not all(isinstance(x, str) and x.strip() for x in val):
        return None, f"[collections.{col_name}].{field_name} must be a list of non-empty strings."
    items = tuple(x.strip() for x in val)
    if not allow_empty and not items:
        return None, f"[collections.{col_name}].{field_name} cannot be empty."
    return items, None


def parse_collections_config(raw: dict[str, Any]) -> tuple[dict[str, CollectionConfig], list[str]]:
    """Validate and parse [collections.<name>] tables from global config.toml."""
    cols_raw = raw.get("collections")
    if cols_raw is None:
        return {}, []
    if not isinstance(cols_raw, dict):
        return {}, ["[collections] must be a TOML table."]

    parsed: dict[str, CollectionConfig] = {}
    warnings: list[str] = []
    for col_name, col_val in cols_raw.items():
        if not isinstance(col_name, str) or not _COLLECTION_NAME_RE.match(col_name):
            warnings.append(f"Invalid collection name '{col_name}' ignored.")
            continue
        if not isinstance(col_val, dict):
            warnings.append(f"[collections.{col_name}] must be a TOML table.")
            continue

        raw_path = col_val.get("path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            warnings.append(f"[collections.{col_name}].path must be a non-empty string.")
            continue
        expanded = Path(raw_path.strip()).expanduser()
        if not expanded.is_absolute():
            warnings.append(f"[collections.{col_name}].path must be absolute (got '{raw_path}').")
            continue

        glob_pats, err = _parse_str_list_field(col_name, "glob", col_val.get("glob"), DEFAULT_COLLECTION_GLOB, allow_empty=False)
        if err or glob_pats is None:
            warnings.append(err or f"Invalid [collections.{col_name}].glob.")
            continue

        ignore_pats, err = _parse_str_list_field(col_name, "ignore", col_val.get("ignore"), DEFAULT_COLLECTION_IGNORE, allow_empty=True)
        if err or ignore_pats is None:
            warnings.append(err or f"Invalid [collections.{col_name}].ignore.")
            continue

        inc_all = col_val.get("include_in_all", False)
        if not isinstance(inc_all, bool):
            warnings.append(f"[collections.{col_name}].include_in_all must be a boolean.")
            continue

        max_files = col_val.get("max_files", 5000)
        if isinstance(max_files, bool) or not isinstance(max_files, int) or max_files < 1:
            warnings.append(f"[collections.{col_name}].max_files must be an integer >= 1.")
            continue

        max_bytes = col_val.get("max_bytes", 262144)
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
            warnings.append(f"[collections.{col_name}].max_bytes must be an integer >= 1.")
            continue

        parsed[col_name] = CollectionConfig(
            name=col_name,
            path=expanded,
            glob=glob_pats,
            ignore=ignore_pats,
            include_in_all=inc_all,
            max_files=max_files,
            max_bytes=max_bytes,
        )
    return parsed, warnings


def _warn_unknown_keys(raw: dict[str, Any], quiet: bool) -> None:
    if quiet:
        return
    for key in find_unknown_config_keys(raw):
        print(f"[rotless] WARN: unknown config key '{key}' ignored.", file=sys.stderr)


def parse_retrieval_config(raw: dict[str, Any]) -> tuple[RetrievalConfig, list[str], list[str]]:
    """Parse and validate [retrieval] config, returning (RetrievalConfig, warnings, security_errors)."""
    ret_raw = raw.get("retrieval")
    if ret_raw is None:
        return RetrievalConfig(), [], []
    if not isinstance(ret_raw, dict):
        return RetrievalConfig(), ["[retrieval] must be a TOML table; using offline FTS5 defaults."], []

    warnings: list[str] = []
    errors: list[str] = []

    top_forbidden = "api_key" in ret_raw
    if top_forbidden:
        errors.append("Forbidden raw 'api_key' in [retrieval]; only 'api_key_env' is permitted.")

    raw_mode = str(ret_raw.get("mode", "fts")).strip().lower() or "fts"
    if raw_mode not in _VALID_RETRIEVAL_MODES:
        warnings.append(f"[retrieval].mode '{raw_mode}' is invalid (expected 'fts' or 'hybrid'); falling back to 'fts'.")
        raw_mode = "fts"

    raw_scopes = ret_raw.get("scopes")
    if raw_scopes is None:
        scopes: tuple[str, ...] = ("memory", "reference")
    elif isinstance(raw_scopes, list) and all(isinstance(s, str) for s in raw_scopes):
        clean_scopes = tuple(dict.fromkeys(s.strip().lower() for s in raw_scopes if s.strip().lower() in _VALID_RETRIEVAL_SCOPES))
        bad_scopes = [s for s in raw_scopes if s.strip().lower() not in _VALID_RETRIEVAL_SCOPES]
        if bad_scopes:
            warnings.append(f"[retrieval].scopes ignored unsupported value(s): {', '.join(bad_scopes)}.")
        scopes = clean_scopes or ("memory", "reference")
    else:
        warnings.append("[retrieval].scopes must be a list of strings; using ['memory', 'reference'].")
        scopes = ("memory", "reference")

    e_raw = ret_raw.get("embedding")
    if e_raw is None:
        e_dict: dict[str, Any] = {}
    elif isinstance(e_raw, dict):
        e_dict = e_raw
    else:
        warnings.append("[retrieval.embedding] must be a TOML table; using defaults.")
        e_dict = {}

    emb_forbidden = "api_key" in e_dict
    if emb_forbidden:
        errors.append("Forbidden raw 'api_key' in [retrieval.embedding]; only 'api_key_env' is permitted.")

    emb_cfg = EmbeddingConfig(
        provider=str(e_dict.get("provider") or "openai-compatible").strip() or "openai-compatible",
        base_url=str(e_dict.get("base_url") or "http://127.0.0.1:11434/v1").strip() or "http://127.0.0.1:11434/v1",
        model=str(e_dict.get("model") or "nomic-embed-text").strip() or "nomic-embed-text",
        api_key_env=str(e_dict.get("api_key_env") or "").strip(),
        timeout_sec=_as_float(e_dict.get("timeout_sec"), 10.0, minimum=0.1, maximum=300.0),
        batch_size=_as_int(e_dict.get("batch_size"), 32, minimum=1),
        dimensions=_as_int(e_dict.get("dimensions"), 0, minimum=0),
        max_retries=_parse_bounded_int(
            e_dict,
            "max_retries",
            default=3,
            minimum=0,
            maximum=10,
            section="retrieval.embedding",
            warnings=warnings,
        ),
        batch_delay_ms=_parse_bounded_int(
            e_dict,
            "batch_delay_ms",
            default=0,
            minimum=0,
            maximum=60000,
            section="retrieval.embedding",
            warnings=warnings,
        ),
        document_task=_parse_optional_str(e_dict, "document_task", section="retrieval.embedding", warnings=warnings),
        query_task=_parse_optional_str(e_dict, "query_task", section="retrieval.embedding", warnings=warnings),
        has_forbidden_api_key=emb_forbidden or top_forbidden,
    )

    rk_raw = ret_raw.get("rerank")
    if rk_raw is None:
        rk_dict: dict[str, Any] = {}
    elif isinstance(rk_raw, dict):
        rk_dict = rk_raw
    else:
        warnings.append("[retrieval.rerank] must be a TOML table; using defaults.")
        rk_dict = {}

    rk_forbidden = "api_key" in rk_dict
    if rk_forbidden:
        errors.append("Forbidden raw 'api_key' in [retrieval.rerank]; only 'api_key_env' is permitted.")

    rk_enabled = rk_dict.get("enabled", False)
    if not isinstance(rk_enabled, bool):
        warnings.append("[retrieval.rerank].enabled must be a boolean; defaulting to false.")
        rk_enabled = False

    rk_cfg = RerankConfig(
        enabled=rk_enabled,
        base_url=str(rk_dict.get("base_url") or "").strip(),
        model=str(rk_dict.get("model") or "").strip(),
        api_key_env=str(rk_dict.get("api_key_env") or "").strip(),
        timeout_sec=_as_float(rk_dict.get("timeout_sec"), 5.0, minimum=0.1, maximum=300.0),
        top_n=_as_int(rk_dict.get("top_n"), 20, minimum=1),
        has_forbidden_api_key=rk_forbidden or top_forbidden,
    )

    ret_cfg = RetrievalConfig(
        mode=raw_mode,
        scopes=scopes,
        rrf_k=_as_int(ret_raw.get("rrf_k"), 60, minimum=1),
        fts_weight=_as_float(ret_raw.get("fts_weight"), 1.0, minimum=0.0, maximum=100.0),
        vector_weight=_as_float(ret_raw.get("vector_weight"), 1.0, minimum=0.0, maximum=100.0),
        max_vector_chunks=_as_int(ret_raw.get("max_vector_chunks"), 20000, minimum=1),
        embedding=emb_cfg,
        rerank=rk_cfg,
        has_forbidden_api_key=top_forbidden or emb_forbidden or rk_forbidden,
    )
    return ret_cfg, warnings, errors


def _parse_bounded_int(
    raw_dict: dict[str, Any],
    key: str,
    *,
    default: int,
    minimum: int,
    maximum: int,
    section: str,
    warnings: list[str],
) -> int:
    if key not in raw_dict or raw_dict[key] is None:
        return default
    val = raw_dict[key]
    if isinstance(val, bool) or not isinstance(val, int) or val < minimum or val > maximum:
        warnings.append(f"[{section}].{key} must be an integer in [{minimum}, {maximum}]; defaulting to {default}.")
        return default
    return val


def _parse_optional_str(
    raw_dict: dict[str, Any],
    key: str,
    *,
    section: str,
    warnings: list[str],
) -> str:
    if key not in raw_dict or raw_dict[key] is None:
        return ""
    val = raw_dict[key]
    if not isinstance(val, str):
        warnings.append(f"[{section}].{key} must be a string; defaulting to ''.")
        return ""
    return val.strip()


def _as_int(val: Any, default: int, minimum: int = 0) -> int:
    if isinstance(val, bool):
        return default
    try:
        parsed = int(val)
        return parsed if parsed >= minimum else default
    except (TypeError, ValueError):
        return default


def _as_float(val: Any, default: float, minimum: float = 0.0, maximum: float = 1.0) -> float:
    if isinstance(val, bool):
        return default
    try:
        parsed = float(val)
        return parsed if math.isfinite(parsed) and minimum <= parsed <= maximum else default
    except (TypeError, ValueError):
        return default


def parse_memories_dir_config(raw: dict[str, Any], default_dir: Path) -> tuple[str, list[str]]:
    """Validate [storage].memories_dir, expanding ~ and rejecting non-string or relative paths."""
    s_raw = raw.get("storage")
    if not isinstance(s_raw, dict) or "memories_dir" not in s_raw or s_raw["memories_dir"] is None:
        return "", []
    raw_val = s_raw["memories_dir"]
    if not isinstance(raw_val, str):
        return "", [f"[storage].memories_dir must be a string; falling back to {default_dir}."]
    stripped = raw_val.strip()
    if not stripped:
        return "", []
    expanded = Path(stripped).expanduser()
    if not expanded.is_absolute():
        return "", [
            f"[storage].memories_dir must be an absolute path (got '{stripped}'); falling back to {default_dir}."
        ]
    return str(expanded), []


def load_config(home_override: str | Path | None = None, *, quiet: bool = False) -> RotlessConfig:
    """Load config.toml using stdlib tomllib with safe defaults and precedence."""
    cfg_path, forced_data_dir = _resolve_config_path(home_override)
    raw: dict[str, Any] = {}
    if cfg_path.is_file() and not cfg_path.is_symlink():
        try:
            raw = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            if not quiet:
                print(f"[rotless] WARN: failed reading {cfg_path}: {exc}", file=sys.stderr)
            raw = {}

    _warn_unknown_keys(raw, quiet=quiet)

    s_raw = raw.get("storage") if isinstance(raw.get("storage"), dict) else {}
    w_raw = raw.get("warmup") if isinstance(raw.get("warmup"), dict) else {}
    r_raw = raw.get("review") if isinstance(raw.get("review"), dict) else {}
    l_raw = raw.get("lint") if isinstance(raw.get("lint"), dict) else {}

    cfg_data_dir = str(s_raw.get("data_dir") or "").strip()
    if forced_data_dir is not None:
        data_dir = forced_data_dir
    elif cfg_data_dir:
        data_dir = Path(cfg_data_dir).expanduser()
    else:
        data_dir = _default_data_dir()

    cfg_memories_dir, mem_warnings = parse_memories_dir_config(raw, data_dir / "memories")

    storage = StorageConfig(
        data_dir=cfg_data_dir,
        memories_dir=cfg_memories_dir,
        session_ttl_days=_as_int(s_raw.get("session_ttl_days"), 30, minimum=0),
        chunk_chars=_as_int(s_raw.get("chunk_chars"), 750, minimum=100),
        chunk_overlap=_as_int(s_raw.get("chunk_overlap"), 120, minimum=0),
    )
    warmup = WarmupConfig(
        enabled=bool(w_raw.get("enabled", True)),
        max_chars=_as_int(w_raw.get("max_chars"), 2500, minimum=200),
        max_cards=_as_int(w_raw.get("max_cards"), 8, minimum=1),
        include_global_fallback=bool(w_raw.get("include_global_fallback", True)),
        git_diff_boost=bool(w_raw.get("git_diff_boost", False)),
        nudge_enabled=bool(w_raw.get("nudge_enabled", True)),
        nudge_cooldown_days=_as_int(w_raw.get("nudge_cooldown_days"), 3, minimum=0),
        nudge_min_issues=_as_int(w_raw.get("nudge_min_issues"), 2, minimum=1),
    )
    review = ReviewConfig(
        default_days=_as_int(r_raw.get("default_days"), 14, minimum=1),
        max_items=_as_int(r_raw.get("max_items"), 5, minimum=1),
    )

    lint_warnings: list[str] = []
    raw_min_eff = l_raw.get("min_efficacy_injections")
    if raw_min_eff is None:
        min_eff_inj = 10
    elif isinstance(raw_min_eff, bool) or not isinstance(raw_min_eff, int) or raw_min_eff < 1:
        lint_warnings.append("[lint].min_efficacy_injections must be an integer >= 1; defaulting to 10.")
        min_eff_inj = 10
    else:
        min_eff_inj = raw_min_eff

    raw_check_ungrounded = l_raw.get("check_ungrounded", False)
    if not isinstance(raw_check_ungrounded, bool):
        lint_warnings.append("[lint].check_ungrounded must be a boolean; defaulting to false.")
        check_ungrounded = False
    else:
        check_ungrounded = raw_check_ungrounded

    lint_cfg = LintConfig(
        duplicate_threshold=_as_float(l_raw.get("duplicate_threshold"), 0.65, minimum=0.1, maximum=1.0),
        max_pinned_warning=_as_int(l_raw.get("max_pinned_warning"), 5, minimum=1),
        min_efficacy_injections=min_eff_inj,
        check_ungrounded=check_ungrounded,
    )
    collections, col_warnings = parse_collections_config(raw)
    retrieval_cfg, ret_warnings, ret_errors = parse_retrieval_config(raw)
    if not quiet:
        for mw in mem_warnings:
            print(f"[rotless] WARN: {mw}", file=sys.stderr)
        for lw in lint_warnings:
            print(f"[rotless] WARN: {lw}", file=sys.stderr)
        for cw in col_warnings:
            print(f"[rotless] WARN: {cw}", file=sys.stderr)
        for rw in ret_warnings:
            print(f"[rotless] WARN: {rw}", file=sys.stderr)
        for re_msg in ret_errors:
            print(f"[rotless] ERROR: {re_msg}", file=sys.stderr)
    return RotlessConfig(
        config_version=_as_int(raw.get("config_version"), CONFIG_VERSION, minimum=1),
        config_path=cfg_path,
        data_dir=data_dir,
        storage=storage,
        warmup=warmup,
        review=review,
        lint=lint_cfg,
        collections=collections,
        retrieval=retrieval_cfg,
    )
