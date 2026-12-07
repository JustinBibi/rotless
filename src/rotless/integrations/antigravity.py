"""Antigravity / agy CLI hooks.json SessionStart hook and skill adapter."""

from __future__ import annotations

import json
from pathlib import Path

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

HOOK_MARKER = "warmup --format agy-hook"


class AntigravityAdapter(IntegrationAdapter):
    name = "antigravity"

    @property
    def gemini_root(self) -> Path:
        return self.home / ".gemini"

    @property
    def config_dir(self) -> Path:
        return self.gemini_root / "config"

    @property
    def hooks_path(self) -> Path:
        return self.config_dir / "hooks.json"

    @property
    def skill_path(self) -> Path:
        return self.config_dir / "skills" / "rotless" / "SKILL.md"

    def detect(self) -> bool:
        return (
            self.config_dir.is_dir()
            or (self.gemini_root / "antigravity").is_dir()
            or (self.gemini_root / "antigravity-cli").is_dir()
        )

    def plan_install(self, bin_path: str | None = None) -> IntegrationPlan:
        if not self.detect():
            return IntegrationPlan(agent=self.name, status="not_detected")
        data, _ = load_json_strict(self.hooks_path)
        cmd = build_hook_command(bin_path, "agy-hook")
        if data is None:
            snippet = json.dumps(
                {"rotless": {"SessionStart": [{"type": "command", "command": cmd, "timeout": 5}]}},
                indent=2,
            )
            return IntegrationPlan(
                agent=self.name,
                status="manual_required",
                manual_snippet=snippet,
                note=f"Could not safely parse {self.hooks_path}; add rotless SessionStart hook manually.",
            )
        rot_section = data.get("rotless") if isinstance(data.get("rotless"), dict) else {}
        ss = rot_section.get("SessionStart") if isinstance(rot_section.get("SessionStart"), list) else []
        hook_installed = any(isinstance(e, dict) and HOOK_MARKER in str(e.get("command") or "") for e in ss)
        skill_current = is_template_current(self.skill_path, "SKILL.md")
        if hook_installed and skill_current:
            return IntegrationPlan(agent=self.name, status="already_installed")
        steps: list[PlanStep] = []
        if not hook_installed:
            steps.append(PlanStep(self.hooks_path, "Add rotless SessionStart hook"))
        if not skill_current:
            verb = "Update" if self.skill_path.exists() else "Install"
            steps.append(PlanStep(self.skill_path, f"{verb} rotless SKILL.md"))
        return IntegrationPlan(agent=self.name, status="ready", steps=steps)

    def apply_install(self, bin_path: str | None = None) -> list[str]:
        plan = self.plan_install(bin_path)
        if plan.status in ("not_detected", "manual_required", "already_installed"):
            return []
        modified: list[str] = []
        data, _ = load_json_strict(self.hooks_path)
        rot_section = data.get("rotless") if (data is not None and isinstance(data.get("rotless"), dict)) else {}
        ss = rot_section.get("SessionStart") if isinstance(rot_section.get("SessionStart"), list) else []
        hook_installed = any(isinstance(e, dict) and HOOK_MARKER in str(e.get("command") or "") for e in ss)
        if data is not None and not hook_installed:
            cmd = build_hook_command(bin_path, "agy-hook")
            data["rotless"] = {
                "SessionStart": [{"type": "command", "command": cmd, "timeout": 5}],
            }
            write_json_atomic(self.hooks_path, data, allowed_root=self.config_dir)
            modified.append(str(self.hooks_path))

        if not is_template_current(self.skill_path, "SKILL.md"):
            ensure_private_dir(self.skill_path.parent)
            atomic_write_text(
                self.skill_path,
                load_template("SKILL.md"),
                allowed_root=self.config_dir,
                mode=0o644,
            )
            modified.append(str(self.skill_path))
        return modified

    def plan_uninstall(self) -> IntegrationPlan:
        if not self.detect():
            return IntegrationPlan(agent=self.name, status="not_installed")
        data, _ = load_json_strict(self.hooks_path)
        steps: list[PlanStep] = []
        if data and "rotless" in data:
            steps.append(PlanStep(self.hooks_path, "Remove rotless hook section"))
        if self.skill_path.is_file() and not self.skill_path.is_symlink():
            steps.append(PlanStep(self.skill_path, "Remove rotless SKILL.md"))
        return IntegrationPlan(agent=self.name, status="ready" if steps else "not_installed", steps=steps)

    def apply_uninstall(self) -> list[str]:
        modified: list[str] = []
        data, _ = load_json_strict(self.hooks_path)
        if data and "rotless" in data:
            data.pop("rotless", None)
            write_json_atomic(self.hooks_path, data, allowed_root=self.config_dir)
            modified.append(str(self.hooks_path))
        if self.skill_path.is_file() and not self.skill_path.is_symlink():
            self.skill_path.unlink()
            modified.append(str(self.skill_path))
        return modified
