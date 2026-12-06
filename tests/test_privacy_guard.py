"""Repository-wide privacy and leak guard for open-source safety."""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCAN_TARGETS = ("src", "tests", "benchmarks", "docs", "README.md", "CHANGELOG.md", "SECURITY.md", "pyproject.toml")

# Build forbidden patterns dynamically so this file does not embed literal private values.
_FORBIDDEN_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "workstation home path",
        re.compile(r"/(?:Users|home)/(?!alice\b|dev\b|user\b|example\b|runner\b|<)[a-zA-Z0-9._-]+/"),
    ),
    (
        "personal email address",
        re.compile(r"[a-zA-Z0-9._%+-]+@(?!example\.com\b|users\.noreply\.github\.com\b)[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"),
    ),
    ("hardcoded local proxy", re.compile(r"127\.0\.0\.1:" + "7890")),
    ("legacy tool identifier", re.compile(r"\b" + "a" + "mem\b")),
    ("legacy dsn token", re.compile("mnemo_" + "dsn", re.I)),
    ("legacy personal corpus", re.compile("My" + "Brain")),
    ("legacy personal profile", re.compile("DEVICE_" + "PROFILE")),
    ("personal browser name", re.compile("ego " + "lite", re.I)),
]


def _iter_repo_files() -> list[Path]:
    files: list[Path] = []
    for rel in SCAN_TARGETS:
        p = REPO_ROOT / rel
        if p.is_file():
            files.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and "__pycache__" not in child.parts and child.suffix in (".py", ".md", ".toml", ".yml", ".mdc"):
                    files.append(child)
    return files


def test_zero_personal_identifiers_in_repository() -> None:
    violations: list[str] = []
    for fpath in _iter_repo_files():
        text = fpath.read_text(encoding="utf-8", errors="replace")
        for label, rx in _FORBIDDEN_PATTERNS:
            for m in rx.finditer(text):
                rel = fpath.relative_to(REPO_ROOT)
                violations.append(f"{rel}: matched {label} ({m.group(0)!r})")
    assert not violations, "Privacy leaks found:\n" + "\n".join(violations)
