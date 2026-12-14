"""Tier 1 agent detection, idempotent init/uninstall orchestration, and Day-0 discovery."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from ..config import DEFAULT_CONFIG_TOML, RotlessConfig, ensure_memories_dir, ensure_private_dir
from ..fs_atomic import atomic_write_text
from ..sessions import ALL_SOURCES, dispatch_list, dispatch_load
from ..trace_audit import detect_correction_lang
from .antigravity import AntigravityAdapter
from .base import IntegrationAdapter, IntegrationPlan
from .claude_code import ClaudeCodeAdapter
from .codex import CodexAdapter
from .cursor import CursorAdapter

ADAPTER_CLASSES: dict[str, type[IntegrationAdapter]] = {
    "claude": ClaudeCodeAdapter,
    "codex": CodexAdapter,
    "antigravity": AntigravityAdapter,
    "cursor": CursorAdapter,
}


def build_adapters(
    *,
    selected: list[str] | None = None,
    home: Path | None = None,
    cwd: Path | None = None,
) -> list[IntegrationAdapter]:
    """Instantiate Tier 1 adapters filtered by optional user selection."""
    names = selected if selected else list(ADAPTER_CLASSES.keys())
    out: list[IntegrationAdapter] = []
    for raw in names:
        key = raw.strip().lower()
        if key in ("agy", "antigravity-cli"):
            key = "antigravity"
        elif key == "claude-code":
            key = "claude"
        cls = ADAPTER_CLASSES.get(key)
        if cls is None:
            raise ValueError(f"Unknown agent '{raw}'. Supported: {', '.join(ADAPTER_CLASSES)}")
        out.append(cls(home=home, cwd=cwd))
    return out


def day0_discover_sessions(
    *,
    home: Path | None = None,
    days: int = 14,
    sample_limit: int = 20,
) -> dict[str, Any]:
    """Perform a fast (<1s) read-only scan of existing local agent sessions for Day-0 onboarding."""
    cutoff = datetime.now(timezone.utc).timestamp() - max(1, days) * 86400
    counts_by_source: dict[str, int] = {}
    recent_summaries = []

    for src in ALL_SOURCES:
        items = dispatch_list(src, limit=100, home=home)
        if items:
            counts_by_source[src] = len(items)
            for item in items:
                if item.updated_ts == 0 or item.updated_ts >= cutoff:
                    recent_summaries.append(item)

    recent_summaries.sort(key=lambda s: s.updated_ts, reverse=True)
    corrections = 0
    errors = 0
    for summary in recent_summaries[:sample_limit]:
        turns = dispatch_load(summary)
        for turn in turns:
            if turn.role == "user" and detect_correction_lang(turn.text):
                corrections += 1
            elif turn.role == "assistant" and "Command exited with code" in turn.text:
                errors += 1

    return {
        "sources": counts_by_source,
        "total_sessions": sum(counts_by_source.values()),
        "sampled_recent": min(len(recent_summaries), sample_limit),
        "correction_signals": corrections,
        "error_signals": errors,
        "cutoff_date": (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d"),
    }


def _ensure_base_files(cfg: RotlessConfig, *, dry_run: bool) -> list[str]:
    created: list[str] = []
    if not dry_run:
        ensure_private_dir(cfg.data_dir)
        ensure_memories_dir(cfg)
        ensure_private_dir(cfg.config_path.parent)
    if not cfg.config_path.exists():
        if not dry_run:
            atomic_write_text(
                cfg.config_path,
                DEFAULT_CONFIG_TOML,
                allowed_root=cfg.config_path.parent,
                mode=0o600,
            )
        created.append(str(cfg.config_path))
    return created


def run_init(
    cfg: RotlessConfig,
    *,
    agents: list[str] | None = None,
    bin_path: str | None = None,
    dry_run: bool = False,
    uninstall: bool = False,
    yes: bool = False,
    no_scan: bool = False,
    as_json: bool = False,
    home: Path | None = None,
    cwd: Path | None = None,
    prompt_fn: Callable[[str], str] | None = None,
) -> int:
    """Initialize rotless config/dirs and install or uninstall Tier 1 agent hooks."""
    adapters = build_adapters(selected=agents, home=home, cwd=cwd)
    plans: list[IntegrationPlan] = [
        a.plan_uninstall() if uninstall else a.plan_install(bin_path=bin_path) for a in adapters
    ]

    if dry_run:
        if as_json:
            print(
                json.dumps(
                    {
                        "dry_run": True,
                        "uninstall": uninstall,
                        "plans": [
                            {
                                "agent": p.agent,
                                "status": p.status,
                                "files": [str(s.path) for s in p.steps],
                                "note": p.note,
                            }
                            for p in plans
                        ],
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return 0
        print(f"[rotless init --dry-run] ({'uninstall' if uninstall else 'install'})")
        if not uninstall and not cfg.config_path.exists():
            print(f"  + create {cfg.config_path} (0600)")
        for p in plans:
            print(f"  - {p.agent}: {p.status}")
            for step in p.steps:
                print(f"      * {step.description}: {step.path}")
            if p.manual_snippet:
                print(f"      ! {p.note}\n{p.manual_snippet}")
        return 0

    ready_plans = [p for p in plans if p.status == "ready"]
    if not yes and ready_plans and sys.stdin.isatty() and not as_json:
        print("Planned agent configuration updates:")
        for p in ready_plans:
            for step in p.steps:
                print(f"  - [{p.agent}] {step.description}: {step.path}")
        ask = prompt_fn or input
        ans = ask("Proceed? [Y/n] ").strip().lower()
        if ans not in ("", "y", "yes"):
            print("Aborted.")
            return 0

    modified: list[str] = []
    if not uninstall:
        modified.extend(_ensure_base_files(cfg, dry_run=False))
    for adapter, plan in zip(adapters, plans, strict=True):
        if uninstall:
            modified.extend(adapter.apply_uninstall())
        elif plan.status == "ready":
            modified.extend(adapter.apply_install(bin_path=bin_path))

    scan_report = None if (uninstall or no_scan) else day0_discover_sessions(home=home)

    if as_json:
        print(
            json.dumps(
                {
                    "uninstall": uninstall,
                    "modified": modified,
                    "plans": [{"agent": p.agent, "status": p.status, "note": p.note} for p in plans],
                    "day0_scan": scan_report,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    if uninstall:
        print(f"[rotless init --uninstall] Removed {len(modified)} integration item(s).")
        for m in modified:
            print(f"  - {m}")
        return 0

    print(f"[rotless init] Initialized data dir: {cfg.data_dir}")
    for p in plans:
        print(f"  - {p.agent}: {p.status}")
        if p.manual_snippet:
            print(f"    ! {p.note}\n{p.manual_snippet}")
    print("  Tip: Undo anytime with `rotless init --uninstall` (0600 .bak backups created before edits).")

    if scan_report is not None:
        total = scan_report["total_sessions"]
        if total > 0:
            src_summary = ", ".join(f"{k} ({v})" for k, v in scan_report["sources"].items())
            print(f"\nDetected local sessions (read-only, 0 bytes uploaded): {src_summary}")
            print(
                f"Sampled {scan_report['sampled_recent']} recent sessions: "
                f"{scan_report['error_signals']} error signals, {scan_report['correction_signals']} user corrections."
            )
            print("Next: Run `rotless review` (~30s) to turn past debugging pain into anti-rot memory.")
        else:
            print("\nNext: Run `rotless add \"<lesson>\" --tags python` to create your first memory card.")
    return 0
