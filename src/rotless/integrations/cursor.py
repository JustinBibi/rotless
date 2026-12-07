"""Cursor project-level .cursor/rules/rotless.mdc adapter."""

from __future__ import annotations

from pathlib import Path

from ..fs_atomic import atomic_write_text, find_git_context
from .base import IntegrationAdapter, IntegrationPlan, PlanStep, is_template_current, load_template


class CursorAdapter(IntegrationAdapter):
    name = "cursor"

    def _target_root(self) -> Path | None:
        git_ctx = find_git_context(self.cwd)
        return git_ctx[0] if git_ctx else None

    def _rule_path(self) -> Path | None:
        root = self._target_root()
        return (root / ".cursor" / "rules" / "rotless.mdc") if root else None

    def detect(self) -> bool:
        root = self._target_root()
        if root is None:
            return False
        return (root / ".cursor").is_dir() or (self.home / ".cursor").is_dir()

    def plan_install(self, bin_path: str | None = None) -> IntegrationPlan:
        del bin_path
        root = self._target_root()
        rule = self._rule_path()
        if root is None or rule is None or not self.detect():
            return IntegrationPlan(agent=self.name, status="not_detected")
        if is_template_current(rule, "cursor_rule.mdc"):
            return IntegrationPlan(agent=self.name, status="already_installed")
        verb = "Update" if rule.exists() else "Install"
        return IntegrationPlan(
            agent=self.name,
            status="ready",
            steps=[PlanStep(rule, f"{verb} Cursor project rule")],
        )

    def apply_install(self, bin_path: str | None = None) -> list[str]:
        plan = self.plan_install(bin_path)
        if plan.status != "ready":
            return []
        root = self._target_root()
        rule = self._rule_path()
        if root is None or rule is None:
            return []
        atomic_write_text(rule, load_template("cursor_rule.mdc"), allowed_root=root, mode=0o644)
        return [str(rule)]

    def plan_uninstall(self) -> IntegrationPlan:
        rule = self._rule_path()
        if rule and rule.is_file() and not rule.is_symlink():
            return IntegrationPlan(
                agent=self.name,
                status="ready",
                steps=[PlanStep(rule, "Remove Cursor project rule")],
            )
        return IntegrationPlan(agent=self.name, status="not_installed")

    def apply_uninstall(self) -> list[str]:
        rule = self._rule_path()
        if rule and rule.is_file() and not rule.is_symlink():
            rule.unlink()
            return [str(rule)]
        return []
