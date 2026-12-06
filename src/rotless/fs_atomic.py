"""Atomic filesystem writes, symlink confinement, POSIX locking, and pure-Python Git detection."""

from __future__ import annotations

import fcntl
import hashlib
import os
import stat
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .config import ensure_private_dir


class CASConflictError(RuntimeError):
    """Raised when a file changed on disk between read and atomic write."""


def sha256_bytes(data: bytes) -> str:
    """Return hex SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    """Return hex SHA-256 digest of UTF-8 encoded text."""
    return sha256_bytes(text.encode("utf-8"))


def _check_no_symlink_under(target: Path, allowed_root: Path | None) -> None:
    """Reject symlinks on target and any parent component inside allowed_root."""
    if target.is_symlink():
        raise OSError(f"Refusing symlink target: {target}")
    if allowed_root is None:
        return
    if allowed_root.is_symlink():
        raise OSError(f"Refusing symlink root: {allowed_root}")

    root_real = allowed_root.resolve()
    cur = target.parent
    # Walk upward until reaching allowed_root; reject any symlink along the path.
    while True:
        if cur.is_symlink():
            raise OSError(f"Refusing symlink ancestor: {cur}")
        if cur == allowed_root or cur.resolve() == root_real:
            break
        if cur == cur.parent:
            raise OSError(f"Path {target} escapes allowed root {allowed_root}")
        cur = cur.parent

    if target.parent.exists():
        parent_real = target.parent.resolve(strict=True)
        if not parent_real.is_relative_to(root_real):
            raise OSError(f"Path {target} escapes allowed root {allowed_root}")


def _fsync_dir(directory: Path) -> None:
    """Best-effort fsync on directory metadata after atomic replace."""
    try:
        dir_fd = os.open(str(directory), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def atomic_write_text(
    target_path: Path,
    content: str,
    expected_sha256: str | None = None,
    allowed_root: Path | None = None,
    mode: int | None = None,
) -> None:
    """Verify optional SHA-256 CAS and replace target atomically via temp + fsync."""
    _check_no_symlink_under(target_path, allowed_root)
    if expected_sha256 is not None:
        if not target_path.exists():
            raise CASConflictError(f"CAS conflict: missing {target_path}")
        cur_sha = sha256_bytes(target_path.read_bytes())
        if cur_sha != expected_sha256:
            raise CASConflictError(
                f"CAS conflict on {target_path}: expected {expected_sha256[:12]}, got {cur_sha[:12]}"
            )

    if not target_path.parent.exists():
        target_path.parent.mkdir(parents=True, exist_ok=True)
    _check_no_symlink_under(target_path, allowed_root)

    orig_mode = stat.S_IMODE(target_path.stat().st_mode) if target_path.exists() else None
    final_mode = mode if mode is not None else orig_mode

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=str(target_path.parent),
            prefix=f".{target_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(content.encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        if final_mode is not None:
            os.chmod(tmp_path, final_mode)
        os.replace(tmp_path, target_path)
        tmp_path = None
        _fsync_dir(target_path.parent)
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def safe_iter_markdown(
    root_dir: Path,
    max_files: int = 200,
    max_bytes: int = 65536,
) -> list[Path]:
    """Safely enumerate regular Markdown files inside root_dir without following symlinks."""
    if root_dir.is_symlink() or not root_dir.is_dir():
        return []
    try:
        root_real = root_dir.resolve(strict=True)
    except OSError:
        return []

    files: list[Path] = []
    try:
        entries = sorted(root_dir.iterdir())
    except OSError:
        return []

    for entry in entries:
        if entry.is_symlink() or entry.suffix.lower() != ".md" or not entry.is_file():
            continue
        try:
            real = entry.resolve(strict=True)
            if not real.is_relative_to(root_real):
                continue
            if real.stat().st_size > max_bytes:
                continue
        except OSError:
            continue
        files.append(real)
        if len(files) >= max_files:
            break
    return files


@contextmanager
def file_lock(lock_path: Path, timeout_sec: float = 10.0) -> Iterator[None]:
    """Acquire an advisory POSIX flock on lock_path with bounded wait."""
    ensure_private_dir(lock_path.parent)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        os.chmod(lock_path, 0o600)
        deadline = time.monotonic() + max(0.0, timeout_sec)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Could not acquire lock {lock_path} within {timeout_sec}s") from None
                time.sleep(0.02)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _resolve_git_common_dir(git_entry: Path) -> Path | None:
    """Resolve the common .git directory for regular repos and git worktrees."""
    if git_entry.is_dir():
        return git_entry.resolve()
    if not git_entry.is_file():
        return None
    try:
        first_line = git_entry.read_text(encoding="utf-8", errors="replace").splitlines()[0].strip()
    except (OSError, IndexError):
        return None
    if not first_line.lower().startswith("gitdir:"):
        return None
    raw_dir = first_line.split(":", 1)[1].strip()
    gitdir = Path(raw_dir)
    if not gitdir.is_absolute():
        gitdir = git_entry.parent / gitdir
    try:
        gitdir_real = gitdir.resolve(strict=True)
    except OSError:
        return None
    commondir_file = gitdir_real / "commondir"
    if commondir_file.is_file():
        try:
            rel_common = commondir_file.read_text(encoding="utf-8", errors="replace").strip()
            common = (gitdir_real / rel_common).resolve(strict=True)
            return common
        except OSError:
            return gitdir_real
    return gitdir_real


def find_git_context(cwd: Path | None = None) -> tuple[Path, Path, str] | None:
    """Locate (project_root, git_common_dir, repo_name) in pure Python without spawning git."""
    start = cwd if cwd is not None else Path.cwd()
    try:
        cur = start.resolve()
    except OSError:
        return None
    if cur.is_file():
        cur = cur.parent

    while True:
        git_entry = cur / ".git"
        if git_entry.exists():
            common_dir = _resolve_git_common_dir(git_entry)
            if common_dir is None:
                return None
            repo_name = common_dir.parent.name if common_dir.name == ".git" else cur.name
            return cur, common_dir, repo_name
        if cur == cur.parent:
            return None
        cur = cur.parent
