"""Atomic filesystem writes, symlink confinement, POSIX locking, and pure-Python Git detection."""

from __future__ import annotations

import fcntl
import fnmatch
import hashlib
import os
import shlex
import shutil
import stat
import subprocess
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


def check_confined_path(target: Path, allowed_root: Path | None) -> None:
    """Verify target and its ancestors are free of symlinks and stay within allowed_root."""
    _check_no_symlink_under(target, allowed_root)
    if allowed_root is not None and target.exists():
        root_real = allowed_root.resolve(strict=True)
        target_real = target.resolve(strict=True)
        if not target_real.is_relative_to(root_real):
            raise OSError(f"Path {target} escapes allowed root {allowed_root}")


def is_path_inside_root(raw_path: str, root: Path) -> bool:
    """Return True if raw_path is an absolute path resolving inside root."""
    if not raw_path:
        return False
    try:
        cand = Path(raw_path).expanduser()
        return cand.is_absolute() and cand.resolve().is_relative_to(root.resolve())
    except (OSError, ValueError):
        return False


def resolve_project_memories_dir(project_root: Path) -> Path | None:
    """Safely resolve <project_root>/.rotless/memories without following symlinks on .rotless or memories."""
    if project_root.is_symlink() or not project_root.is_dir():
        return None
    dot_dir = project_root / ".rotless"
    mem_dir = dot_dir / "memories"
    if dot_dir.is_symlink() or mem_dir.is_symlink() or not mem_dir.is_dir():
        return None
    try:
        root_real = project_root.resolve(strict=True)
        mem_real = mem_dir.resolve(strict=True)
    except OSError:
        return None
    return mem_real if mem_real.is_relative_to(root_real) else None


def launch_temp_editor(
    initial_text: str,
    *,
    prefix: str = "rotless-edit-",
    raise_on_error: bool = True,
) -> str | None:
    """Open initial_text in $VISUAL/$EDITOR inside an isolated 0700 temp directory."""
    editor_raw = os.environ.get("VISUAL") or os.environ.get("EDITOR") or "vi"
    parts = shlex.split(editor_raw)
    if not parts:
        return None
    exe = shutil.which(parts[0])
    if not exe:
        if raise_on_error:
            raise ValueError(f"Editor not found: {parts[0]}")
        return None

    with tempfile.TemporaryDirectory(prefix=prefix) as tmp_dir:
        os.chmod(tmp_dir, 0o700)
        tmp_path = Path(tmp_dir) / "card.md"
        fd = os.open(str(tmp_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(initial_text)
        proc = subprocess.run([exe, *parts[1:], str(tmp_path)], check=False)  # noqa: S603
        if proc.returncode != 0:
            if raise_on_error:
                raise ValueError(f"Editor exited with code {proc.returncode}.")
            return None
        if tmp_path.is_symlink() or not tmp_path.is_file():
            raise OSError(f"Unsafe edited temp file: {tmp_path}")
        return tmp_path.read_text(encoding="utf-8")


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


def _match_glob_segments(path_parts: tuple[str, ...], pat_parts: tuple[str, ...]) -> bool:
    """Match POSIX path segments against glob pattern segments supporting '**'."""
    memo: dict[tuple[int, int], bool] = {}

    def _dp(i: int, j: int) -> bool:
        key = (i, j)
        if key in memo:
            return memo[key]
        if j == len(pat_parts):
            res = i == len(path_parts)
        elif pat_parts[j] == "**":
            res = _dp(i, j + 1) or (i < len(path_parts) and _dp(i + 1, j))
        elif i < len(path_parts) and fnmatch.fnmatchcase(path_parts[i], pat_parts[j]):
            res = _dp(i + 1, j + 1)
        else:
            res = False
        memo[key] = res
        return res

    return _dp(0, 0)


def match_posix_glob(rel_posix: str, pattern: str) -> bool:
    """Match a POSIX relative path against a glob pattern supporting '**'."""
    clean_path = rel_posix.strip("/")
    clean_pat = pattern.strip("/")
    if not clean_path or not clean_pat:
        return False
    path_parts = tuple(p for p in clean_path.split("/") if p and p != ".")
    pat_parts = tuple(p for p in clean_pat.split("/") if p and p != ".")
    if not path_parts or not pat_parts:
        return False
    return _match_glob_segments(path_parts, pat_parts)


def matches_ignore_pattern(rel_posix: str, pattern: str) -> bool:
    """Return True if rel_posix matches an ignore pattern (full path or bare segment/filename)."""
    clean_pat = pattern.strip("/")
    if not clean_pat:
        return False
    if match_posix_glob(rel_posix, clean_pat):
        return True
    if "/" not in clean_pat and "**" not in clean_pat:
        return any(fnmatch.fnmatchcase(seg, clean_pat) for seg in rel_posix.split("/") if seg)
    return False


def safe_iter_collection_files(
    root_dir: Path,
    *,
    glob_patterns: tuple[str, ...] = ("**/*.md",),
    ignore_patterns: tuple[str, ...] = (),
    max_files: int = 5000,
    max_bytes: int = 262144,
) -> list[tuple[Path, str]]:
    """Safely enumerate regular files in a collection root without following symlinks."""
    if root_dir.is_symlink() or not root_dir.is_dir():
        return []
    root_real = root_dir.resolve(strict=True)

    results: list[tuple[Path, str]] = []
    stack: list[Path] = [root_dir]
    while stack:
        cur_dir = stack.pop()
        try:
            entries = sorted(cur_dir.iterdir(), key=lambda p: p.name)
        except PermissionError:
            if cur_dir == root_dir:
                raise
            continue
        except OSError:
            continue

        dirs_to_push: list[Path] = []
        for entry in entries:
            if entry.is_symlink():
                continue
            try:
                rel_posix = entry.relative_to(root_dir).as_posix()
                real = entry.resolve(strict=True)
                if not real.is_relative_to(root_real):
                    continue
            except (OSError, ValueError):
                continue

            if any(matches_ignore_pattern(rel_posix, pat) for pat in ignore_patterns):
                continue

            if entry.is_dir():
                dirs_to_push.append(entry)
            elif entry.is_file():
                if not any(match_posix_glob(rel_posix, pat) for pat in glob_patterns):
                    continue
                try:
                    if real.stat().st_size > max_bytes:
                        continue
                except OSError:
                    continue
                results.append((real, rel_posix))
                if len(results) >= max_files:
                    return results

        # Push in reverse order so sorted traversal remains depth-first ascending.
        stack.extend(reversed(dirs_to_push))
    return results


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
