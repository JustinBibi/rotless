"""Configuration paths, TOML loading, and strict local permission helpers."""

from __future__ import annotations

import os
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
session_ttl_days = 30
chunk_chars = 750
chunk_overlap = 120

[warmup]
enabled = true
max_chars = 2500
max_cards = 8
include_global_fallback = true   # Only cards explicitly tagged "global"
git_diff_boost = false

[review]
default_days = 14
max_items = 5

[lint]
duplicate_threshold = 0.65
max_pinned_warning = 5
"""

_KNOWN_TOP_KEYS = frozenset({"config_version", "storage", "warmup", "review", "lint"})
_KNOWN_SECTION_KEYS: dict[str, frozenset[str]] = {
    "storage": frozenset({"data_dir", "session_ttl_days", "chunk_chars", "chunk_overlap"}),
    "warmup": frozenset({"enabled", "max_chars", "max_cards", "include_global_fallback", "git_diff_boost"}),
    "review": frozenset({"default_days", "max_items"}),
    "lint": frozenset({"duplicate_threshold", "max_pinned_warning"}),
}


@dataclass(frozen=True)
class StorageConfig:
    """Storage and chunking parameters."""

    data_dir: str = ""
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

    @property
    def memories_dir(self) -> Path:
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


def ensure_private_dir(path: Path) -> Path:
    """Ensure directory exists with 0700 permissions, refusing symlinks."""
    if path.is_symlink():
        raise OSError(f"Refusing symlink directory: {path}")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink():
        raise OSError(f"Refusing symlink directory: {path}")
    os.chmod(path, 0o700)
    return path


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
        if key in _KNOWN_SECTION_KEYS and isinstance(val, dict):
            allowed = _KNOWN_SECTION_KEYS[key]
            for sub_key in val:
                if sub_key not in allowed:
                    unknown.append(f"[{key}].{sub_key}")
    return unknown


def _warn_unknown_keys(raw: dict[str, Any], quiet: bool) -> None:
    if quiet:
        return
    for key in find_unknown_config_keys(raw):
        print(f"[rotless] WARN: unknown config key '{key}' ignored.", file=sys.stderr)


def _as_int(val: Any, default: int, minimum: int = 0) -> int:
    try:
        parsed = int(val)
        return parsed if parsed >= minimum else default
    except (TypeError, ValueError):
        return default


def _as_float(val: Any, default: float, minimum: float = 0.0, maximum: float = 1.0) -> float:
    try:
        parsed = float(val)
        return parsed if minimum <= parsed <= maximum else default
    except (TypeError, ValueError):
        return default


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

    storage = StorageConfig(
        data_dir=cfg_data_dir,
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
    )
    review = ReviewConfig(
        default_days=_as_int(r_raw.get("default_days"), 14, minimum=1),
        max_items=_as_int(r_raw.get("max_items"), 5, minimum=1),
    )
    lint_cfg = LintConfig(
        duplicate_threshold=_as_float(l_raw.get("duplicate_threshold"), 0.65, minimum=0.1, maximum=1.0),
        max_pinned_warning=_as_int(l_raw.get("max_pinned_warning"), 5, minimum=1),
    )
    return RotlessConfig(
        config_version=_as_int(raw.get("config_version"), CONFIG_VERSION, minimum=1),
        config_path=cfg_path,
        data_dir=data_dir,
        storage=storage,
        warmup=warmup,
        review=review,
        lint=lint_cfg,
    )
