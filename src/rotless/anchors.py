"""Code-anchor parsing, validation, and zero-dependency drift verification."""

from __future__ import annotations

import ast
import os
import re
import stat
from pathlib import Path
from typing import Any

from .text_utils import has_invisible_unicode

VALID_PRIORITIES = ("pinned", "high", "normal", "low")
_VALID_PRIORITY_SET = frozenset(VALID_PRIORITIES)
_MAX_SYMBOL_SCAN_BYTES = 524288
_MAX_ANCHOR_LENGTH = 512
_MAX_SYMBOL_PARTS = 8
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def normalize_priority(raw: Any) -> str:
    """Normalize priority metadata to a valid value, defaulting to 'normal'."""
    val = str(raw or "").strip().lower()
    return val if val in _VALID_PRIORITY_SET else "normal"


def validate_priority(raw: str) -> str:
    """Validate an explicit priority string, raising ValueError if unsupported."""
    val = (raw or "").strip().lower()
    if not val:
        return "normal"
    if val not in _VALID_PRIORITY_SET:
        opts = ", ".join(VALID_PRIORITIES)
        raise ValueError(f"Invalid priority '{raw}'. Expected one of: {opts}.")
    return val


def _split_anchor_items(raw: Any) -> list[str]:
    if isinstance(raw, str):
        return [part.strip(" ") for part in raw.split(",")]
    if isinstance(raw, (list, tuple, set)):
        return [str(part).strip(" ") for part in raw]
    return []


def normalize_anchors(raw: Any) -> list[str]:
    """Normalize comma-separated string or iterable of anchors into unique POSIX strings."""
    out: list[str] = []
    seen: set[str] = set()
    for raw_item in _split_anchor_items(raw):
        item = raw_item.strip()
        if not item:
            continue
        if "::" in item:
            path_part, sym_part = item.split("::", 1)
            norm_path = path_part.strip().replace("\\", "/")
            norm_sym = sym_part.strip()
            # Preserve trailing '::' so strict validation can reject empty symbols.
            norm = f"{norm_path}::{norm_sym}"
        else:
            norm = item.replace("\\", "/")
        if norm and norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


def validate_anchors(raw: Any) -> list[str]:
    """Validate and canonicalize anchors, raising ValueError on malformed syntax."""
    out: list[str] = []
    seen: set[str] = set()
    for item in _split_anchor_items(raw):
        if not item:
            continue
        rel_path, symbol = parse_anchor(item)
        canon = f"{rel_path}::{symbol}" if symbol else rel_path
        if canon not in seen:
            seen.add(canon)
            out.append(canon)
    return out


def parse_anchor(anchor: str) -> tuple[str, str]:
    """Parse and validate a repo-relative anchor ('path[::symbol]')."""
    raw = (anchor or "").strip()
    if not raw:
        raise ValueError("Anchor cannot be empty.")
    if len(raw) > _MAX_ANCHOR_LENGTH:
        raise ValueError(f"Anchor exceeds {_MAX_ANCHOR_LENGTH} character limit.")
    if any(ch in raw for ch in "\r\n\t") or has_invisible_unicode(raw):
        raise ValueError("Anchor contains invisible Unicode or control characters.")

    if "::" in raw:
        path_part, sym_part = raw.split("::", 1)
        rel_path = path_part.strip().replace("\\", "/")
        symbol = sym_part.strip()
        if not symbol:
            raise ValueError(f"Anchor '{anchor}' has empty symbol after '::'.")
        sym_parts = [p for p in symbol.split(".") if p]
        if len(sym_parts) > _MAX_SYMBOL_PARTS:
            raise ValueError(f"Anchor symbol exceeds {_MAX_SYMBOL_PARTS} dotted segments: '{anchor}'.")
    else:
        rel_path = raw.replace("\\", "/")
        symbol = ""

    if not rel_path:
        raise ValueError(f"Anchor '{anchor}' is missing a relative path.")
    if rel_path.startswith("/") or _WINDOWS_DRIVE_RE.match(rel_path):
        raise ValueError(f"Anchor path must be repository-relative: '{anchor}'.")

    segments = [seg for seg in rel_path.split("/") if seg and seg != "."]
    if not segments:
        raise ValueError(f"Anchor path must point to a file or directory: '{anchor}'.")
    if any(seg == ".." for seg in segments):
        raise ValueError(f"Anchor path cannot traverse parent directories ('..'): '{anchor}'.")

    clean_rel = "/".join(segments)
    if rel_path.endswith("/") and not clean_rel.endswith("/"):
        clean_rel += "/"
    return clean_rel, symbol


def _resolve_confined_target(rel_path: str, project_root: Path) -> tuple[Path | None, str]:
    """Resolve rel_path inside project_root without following symlinks."""
    if project_root.is_symlink() or not project_root.is_dir():
        return None, "invalid project root"
    try:
        root_real = project_root.resolve(strict=True)
    except OSError:
        return None, "unresolvable project root"

    clean_rel = rel_path.rstrip("/")
    parts = [p for p in clean_rel.split("/") if p and p != "."]
    cur = project_root
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            return None, f"symlink component rejected: {part}"
        if not cur.exists():
            return None, f"missing path: {rel_path}"

    try:
        target_real = cur.resolve(strict=True)
    except OSError:
        return None, f"unresolvable path: {rel_path}"
    if not target_real.is_relative_to(root_real):
        return None, f"path escapes repository root: {rel_path}"
    if rel_path.endswith("/") and not target_real.is_dir():
        return None, f"expected directory path: {rel_path}"
    return target_real, ""


def check_anchor_path_exists(anchor: str, project_root: Path) -> tuple[bool, str]:
    """Fast check verifying anchor syntax, symlink confinement, and path existence."""
    try:
        rel_path, _ = parse_anchor(anchor)
    except ValueError as exc:
        return False, str(exc)
    target, err = _resolve_confined_target(rel_path, project_root)
    if target is None:
        return False, err
    return True, ""


def _collect_python_symbols(text: str) -> set[str]:
    """Extract class, function, method, and module/class constant names via iterative stdlib ast walk."""
    tree = ast.parse(text)
    symbols: set[str] = set()
    stack: list[tuple[ast.AST, tuple[str, ...], bool]] = [(tree, (), False)]
    while stack:
        node, class_stack, in_func = stack.pop()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                continue
            if isinstance(child, ast.ClassDef):
                symbols.add(child.name)
                if class_stack:
                    symbols.add(f"{'.'.join(class_stack)}.{child.name}")
                stack.append((child, (*class_stack, child.name), False))
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                symbols.add(child.name)
                if class_stack and not in_func:
                    symbols.add(f"{class_stack[-1]}.{child.name}")
                    symbols.add(f"{'.'.join(class_stack)}.{child.name}")
                stack.append((child, class_stack, True))
            elif not in_func and isinstance(child, ast.Assign):
                for tgt in child.targets:
                    if isinstance(tgt, ast.Name):
                        symbols.add(tgt.id)
                        if class_stack:
                            symbols.add(f"{class_stack[-1]}.{tgt.id}")
                            symbols.add(f"{'.'.join(class_stack)}.{tgt.id}")
            elif not in_func and isinstance(child, ast.AnnAssign):
                if isinstance(child.target, ast.Name):
                    name = child.target.id
                    symbols.add(name)
                    if class_stack:
                        symbols.add(f"{class_stack[-1]}.{name}")
                        symbols.add(f"{'.'.join(class_stack)}.{name}")
            else:
                stack.append((child, class_stack, in_func))
    return symbols


def _match_text_symbol(text: str, symbol: str) -> bool:
    """Fallback/non-Python word-boundary matcher for symbol or Class.method references."""
    clean = symbol.strip()
    if not clean:
        return False
    if "." in clean:
        parts = [p.strip() for p in clean.split(".") if p.strip()]
        if not parts:
            return False
        if re.search(rf"(?<!\w){re.escape(clean)}(?!\w)", text):
            return True
        return all(re.search(rf"(?<!\w){re.escape(part)}(?!\w)", text) for part in parts)
    return bool(re.search(rf"(?<!\w){re.escape(clean)}(?!\w)", text))


def check_anchor_full(anchor: str, project_root: Path) -> tuple[bool, str]:
    """Validate anchor path existence and optional symbol presence (AST for .py, regex otherwise)."""
    try:
        rel_path, symbol = parse_anchor(anchor)
    except ValueError as exc:
        return False, str(exc)

    target, err = _resolve_confined_target(rel_path, project_root)
    if target is None:
        return False, err
    if not symbol:
        return True, ""
    if target.is_dir():
        return False, f"symbol anchor cannot target directory: {rel_path}"

    fd = -1
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(target), flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return False, f"anchor target is not a regular file: {rel_path}"
        if st.st_size > _MAX_SYMBOL_SCAN_BYTES:
            return False, f"anchor target exceeds 512KB limit: {rel_path}"
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw_bytes = fh.read(_MAX_SYMBOL_SCAN_BYTES + 1)
        if len(raw_bytes) > _MAX_SYMBOL_SCAN_BYTES:
            return False, f"anchor target exceeds 512KB limit: {rel_path}"
        text = raw_bytes.decode("utf-8", errors="replace")
    except OSError as exc:
        return False, f"cannot read anchor file: {exc}"
    finally:
        if fd >= 0:
            os.close(fd)

    if target.suffix.lower() == ".py":
        try:
            py_symbols = _collect_python_symbols(text)
            if symbol in py_symbols:
                return True, ""
            return False, f"symbol '{symbol}' not found in {rel_path}"
        except (SyntaxError, ValueError, RecursionError):
            pass

    if _match_text_symbol(text, symbol):
        return True, ""
    return False, f"symbol '{symbol}' not found in {rel_path}"


def anchor_matches_subpath(anchor: str, rel_subpath: str) -> bool:
    """Return True if a repo-relative subpath overlaps with an anchor's relative path."""
    try:
        anchor_rel, _ = parse_anchor(anchor)
    except ValueError:
        return False
    a_clean = anchor_rel.rstrip("/").strip()
    s_clean = (rel_subpath or "").strip().replace("\\", "/").strip("/")
    if not a_clean or not s_clean or s_clean == ".":
        return False
    return (
        a_clean == s_clean
        or s_clean.startswith(a_clean + "/")
        or a_clean.startswith(s_clean + "/")
    )
