"""Claude Code settings.json SessionStart hook and skill adapter."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..config import ensure_private_dir
from ..fs_atomic import atomic_write_text
from .base import (
    IntegrationAdapter,
    IntegrationPlan,
    PlanStep,
    build_hook_command,
    is_template_current,
    load_json_strict,
    load_template,
    write_json_atomic,
)

HOOK_MARKER = "warmup --format claude-hook"


def _is_rotless_entry(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    for hook in entry.get("hooks") or []:
        if isinstance(hook, dict) and HOOK_MARKER in str(hook.get("command") or ""):
            return True
    return False


class ClaudeCodeAdapter(IntegrationAdapter):
    name = "claude"

    @property
    def root_dir(self) -> Path:
        return self.home / ".claude"

    @property
    def settings_path(self) -> Path:
        return self.root_dir / "settings.json"

    @property
    def skill_path(self) -> Path:
        return self.root_dir / "skills" / "rotless" / "SKILL.md"

    def detect(self) -> bool:
        return self.root_dir.is_dir()

    def plan_install(self, bin_path: str | None = None) -> IntegrationPlan:
        if not self.detect():
            return IntegrationPlan(agent=self.name, status="not_detected")
        data, state = load_json_strict(self.settings_path)
        cmd = build_hook_command(bin_path, "claude-hook")
        if data is None:
            snippet = json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": cmd}]}]}}, indent=2)
            return IntegrationPlan(
                agent=self.name,
                status="manual_required",
                manual_snippet=snippet,
                note=f"Could not safely parse {self.settings_path} (JSONC/comments); add SessionStart hook manually.",
            )
        hooks = data.get("hooks") if isinstance(data.get("hooks"), dict) else {}
        ss = hooks.get("SessionStart") if isinstance(hooks.get("SessionStart"), list) else []
        hook_installed = any(_is_rotless_entry(item) for item in ss)
        skill_current = is_template_current(self.skill_path, "SKILL.md")
        if hook_installed and skill_current:
            return IntegrationPlan(agent=self.name, status="already_installed")
        steps: list[PlanStep] = []
        if not hook_installed:
            steps.append(PlanStep(self.settings_path, "Add SessionStart warmup hook"))
        if not skill_current:
            verb = "Update" if self.skill_path.exists() else "Install"
            steps.append(PlanStep(self.skill_path, f"{verb} rotless SKILL.md"))
        return IntegrationPlan(agent=self.name, status="ready", steps=steps)

    def apply_install(self, bin_path: str | None = None) -> list[str]:
        plan = self.plan_install(bin_path)
        if plan.status in ("not_detected", "manual_required", "already_installed"):
            return []
        modified: list[str] = []
        data, _ = load_json_strict(self.settings_path)
        hooks = data.get("hooks") if (data is not None and isinstance(data.get("hooks"), dict)) else {}
        ss_cur = hooks.get("SessionStart") if isinstance(hooks.get("SessionStart"), list) else []
        hook_installed = any(_is_rotless_entry(item) for item in ss_cur)
        if data is not None and not hook_installed:
            hooks = data.setdefault("hooks", {})
            if not isinstance(hooks, dict):
                hooks = {}
                data["hooks"] = hooks
            ss = hooks.setdefault("SessionStart", [])
            if isinstance(ss, list):
                cmd = build_hook_command(bin_path, "claude-hook")
                cleaned = [e for e in ss if not _is_rotless_entry(e)]
                cleaned.append({"hooks": [{"type": "command", "command": cmd}]})
                hooks["SessionStart"] = cleaned
                write_json_atomic(self.settings_path, data, allowed_root=self.root_dir)
                modified.append(str(self.settings_path))

        if not is_template_current(self.skill_path, "SKILL.md"):
            ensure_private_dir(self.skill_path.parent)
            atomic_write_text(
                self.skill_path,
                load_template("SKILL.md"),
                allowed_root=self.root_dir,
                mode=0o644,
            )
            modified.append(str(self.skill_path))
        return modified

    def plan_uninstall(self) -> IntegrationPlan:
        if not self.detect():
            return IntegrationPlan(agent=self.name, status="not_installed")
        data, _ = load_json_strict(self.settings_path)
        steps: list[PlanStep] = []
        if data and isinstance(data.get("hooks"), dict):
            ss = data["hooks"].get("SessionStart")
            if isinstance(ss, list) and any(_is_rotless_entry(e) for e in ss):
                steps.append(PlanStep(self.settings_path, "Remove SessionStart warmup hook"))
        if self.skill_path.is_file() and not self.skill_path.is_symlink():
            steps.append(PlanStep(self.skill_path, "Remove rotless SKILL.md"))
        return IntegrationPlan(agent=self.name, status="ready" if steps else "not_installed", steps=steps)

    def apply_uninstall(self) -> list[str]:
        modified: list[str] = []
        data, _ = load_json_strict(self.settings_path)
        if data and isinstance(data.get("hooks"), dict):
            ss = data["hooks"].get("SessionStart")
            if isinstance(ss, list):
                new_ss = [e for e in ss if not _is_rotless_entry(e)]
                if len(new_ss) != len(ss):
                    if new_ss:
                        data["hooks"]["SessionStart"] = new_ss
                    else:
                        data["hooks"].pop("SessionStart", None)
                    write_json_atomic(self.settings_path, data, allowed_root=self.root_dir)
                    modified.append(str(self.settings_path))
        if self.skill_path.is_file() and not self.skill_path.is_symlink():
            self.skill_path.unlink()
            modified.append(str(self.skill_path))
        return modified
