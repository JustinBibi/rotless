"""Anti-corruption layer for idempotent, backup-safe agent hook and skill installation."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import sys
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..config import ensure_private_dir
from ..fs_atomic import atomic_write_text


@dataclass
class PlanStep:
    """Single planned file modification or manual instruction."""

    path: Path
    description: str


@dataclass
class IntegrationPlan:
    """Dry-runnable install or uninstall plan for one coding agent."""

    agent: str
    status: str  # ready | already_installed | manual_required | not_detected | not_installed
    steps: list[PlanStep] = field(default_factory=list)
    manual_snippet: str = ""
    note: str = ""


def build_hook_command(bin_path: str | None, fmt: str) -> str:
    """Construct a shell-safe warmup command without interpolating $PWD."""
    if bin_path:
        exe = shlex.quote(bin_path)
    else:
        which_bin = shutil.which("rotless")
        if which_bin:
            exe = shlex.quote(which_bin)
        else:
            exe = f"{shlex.quote(sys.executable)} -m rotless"
    return f"{exe} warmup --format {fmt}"


def load_template(name: str) -> str:
    """Read a bundled template file from integrations/templates/."""
    tpl_path = Path(__file__).parent / "templates" / name
    return tpl_path.read_text(encoding="utf-8")


def is_template_current(target: Path, template_name: str) -> bool:
    """Return True if target exists as a regular file matching the bundled template."""
    if target.is_symlink() or not target.is_file():
        return False
    try:
        return target.read_text(encoding="utf-8") == load_template(template_name)
    except OSError:
        return False


def make_private_backup(target: Path) -> Path | None:
    """Create a 0600 backup copy next to target before mutation."""
    if not target.exists() or target.is_symlink():
        return None
    data = target.read_bytes()
    candidate = target.with_name(f"{target.name}.rotless.bak")
    if candidate.exists():
        idx = 1
        while True:
            alt = target.with_name(f"{target.name}.rotless.{idx}.bak")
            if not alt.exists():
                candidate = alt
                break
            idx += 1
    fd = os.open(str(candidate), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    return candidate


def load_json_strict(path: Path) -> tuple[dict[str, Any] | None, str]:
    """Load JSON strictly; return (None, 'manual_required') if JSONC/invalid."""
    if path.is_symlink():
        return None, "symlink_refused"
    if not path.exists():
        return {}, "ok"
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError:
        return None, "read_error"
    if not raw.strip():
        return {}, "ok"
    try:
        parsed = json.loads(raw)
    except ValueError:
        return None, "manual_required"
    if not isinstance(parsed, dict):
        return None, "manual_required"
    return parsed, "ok"


def write_json_atomic(path: Path, data: dict[str, Any], *, allowed_root: Path) -> Path | None:
    """Backup existing file with 0600, validate JSON serialization, and write atomically."""
    ensure_private_dir(path.parent)
    serialized = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    json.loads(serialized)
    bak = make_private_backup(path)
    atomic_write_text(path, serialized, allowed_root=allowed_root, mode=0o600)
    return bak


class IntegrationAdapter(ABC):
    """Contract implemented by all Tier 1 agent adapters."""

    name: str = ""

    def __init__(self, *, home: Path | None = None, cwd: Path | None = None) -> None:
        self.home = home or Path.home()
        self.cwd = cwd or Path.cwd()

    @abstractmethod
    def detect(self) -> bool:
        """Return True if this coding agent appears installed on the machine."""

    @abstractmethod
    def plan_install(self, bin_path: str | None = None) -> IntegrationPlan:
        """Inspect current files and return an install plan without mutating disk."""

    @abstractmethod
    def apply_install(self, bin_path: str | None = None) -> list[str]:
        """Execute installation idempotently and return modified path descriptions."""

    @abstractmethod
    def plan_uninstall(self) -> IntegrationPlan:
        """Inspect current files and return an uninstall plan."""

    @abstractmethod
    def apply_uninstall(self) -> list[str]:
        """Remove rotless hooks/skills cleanly and return modified paths."""
