"""30-second interactive memory review inbox with SQLite state deduplication."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .config import RotlessConfig
from .fs_atomic import find_git_context
from .models import ReviewCandidate
from .store import connect_ro, connect_rw, get_review_decision, set_review_decision
from .sync import maybe_auto_sync
from .text_utils import contains_local_abs_path, parse_iso_datetime
from .trace_audit import scan_candidates
from .vault import DuplicateCardError, add_card, supersede_card


def _is_decided_active(row: Any, now: datetime) -> bool:
    if row is None:
        return False
    exp = str(row["expires_at"] or "").strip()
    if not exp:
        return True
    exp_dt = parse_iso_datetime(exp)
    return exp_dt is not None and now < exp_dt


def _collect_pending(cfg: RotlessConfig, *, days: int, limit: int) -> tuple[int, list[ReviewCandidate]]:
    conn = connect_ro(cfg.db_path, busy_timeout_ms=1000)
    if conn is None:
        return 0, []
    try:
        report = scan_candidates(conn, days=days, limit=max(limit * 4, 25))
        now = datetime.now(timezone.utc)
        pending: list[ReviewCandidate] = []
        for cand in report["candidates"]:
            row = get_review_decision(conn, cand.candidate_hash)
            if _is_decided_active(row, now):
                continue
            pending.append(cand)
            if len(pending) >= limit:
                break
        return int(report["sessions_scanned"]), pending
    finally:
        conn.close()


def _edit_in_editor(cand: ReviewCandidate) -> tuple[str, list[str], str] | None:
    editor_raw = os.environ.get("VISUAL") or os.environ.get("EDITOR") or "vi"
    parts = shlex.split(editor_raw)
    if not parts:
        return None
    exe = shutil.which(parts[0])
    if not exe:
        print(f"Editor not found: {parts[0]}", file=sys.stderr)
        return None

    template = f"TITLE: {cand.title}\nTAGS: {', '.join(cand.tags)}\n\n{cand.body}\n"
    fd, tmp_name = tempfile.mkstemp(prefix="rotless-review-", suffix=".md")
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        os.chmod(tmp_path, 0o600)
        tmp_path.write_text(template, encoding="utf-8")
        subprocess.run([exe, *parts[1:], str(tmp_path)], check=False)  # noqa: S603
        edited = tmp_path.read_text(encoding="utf-8")
    finally:
        tmp_path.unlink(missing_ok=True)

    lines = edited.splitlines()
    title = cand.title
    tags = list(cand.tags)
    body_start = 0
    for idx, line in enumerate(lines):
        if line.startswith("TITLE:"):
            title = line.split(":", 1)[1].strip() or title
            body_start = idx + 1
        elif line.startswith("TAGS:"):
            tags = [t.strip() for t in line.split(":", 1)[1].split(",") if t.strip()]
            body_start = idx + 1
        elif line.strip() == "" and idx <= 2:
            body_start = idx + 1
        else:
            break
    body = "\n".join(lines[body_start:]).strip()
    return (title, tags, body) if body else None


def _record_decision(
    cfg: RotlessConfig,
    candidate_hash: str,
    kind: str,
    action: str,
    target_doc_id: str = "",
) -> None:
    conn = connect_rw(cfg.db_path)
    try:
        set_review_decision(conn, candidate_hash, kind, action, target_doc_id=target_doc_id)
        conn.commit()
    finally:
        conn.close()


def _safe_local_source_ref(source_ref: str, cwd: Path | None) -> str:
    ref = (source_ref or "").strip()
    if not ref or not contains_local_abs_path(ref):
        return ref
    git_ctx = find_git_context(cwd)
    if git_ctx is not None:
        try:
            ref_path = Path(ref).expanduser()
            if ref_path.is_absolute() and ref_path.resolve().is_relative_to(git_ctx[0].resolve()):
                return ref
        except (OSError, ValueError):
            pass
    return ""


def _save_candidate(
    cfg: RotlessConfig,
    cand: ReviewCandidate,
    *,
    local: bool,
    cwd: Path | None,
    allow_redacted: bool,
    force: bool,
    title: str | None = None,
    tags: list[str] | None = None,
    body: str | None = None,
) -> dict[str, Any]:
    effective_ref = _safe_local_source_ref(cand.source_ref, cwd) if local else cand.source_ref
    return add_card(
        cfg,
        body or cand.body,
        tags=tags if tags is not None else cand.tags,
        title=title or cand.title,
        card_type="pitfall" if cand.kind == "correction" else "learning",
        local=local,
        cwd=cwd,
        verified=True,
        source_session=cand.source_session,
        source_ref=effective_ref,
        force=force,
        allow_redacted=allow_redacted,
    )


def _print_save_error(exc: Exception, *, use_local: bool) -> None:
    if isinstance(exc, DuplicateCardError):
        print(f"Save blocked ({exc.report['create_safety']} duplicate):", file=sys.stderr)
        for match in exc.report.get("matches", [])[:3]:
            print(f"  - {match['doc_id']} | {match['title']} ({match['reason']})", file=sys.stderr)
        print("Tip: press [s]upersede, [e]dit, or [i]gnore.", file=sys.stderr)
        return
    print(f"Save blocked: {exc}", file=sys.stderr)
    if use_local:
        print(
            "Tip: press [e]dit to sanitize before local save, or [a]pprove to store in your private global vault.",
            file=sys.stderr,
        )


def run_review(
    cfg: RotlessConfig,
    *,
    days: int | None = None,
    limit: int | None = None,
    no_sync: bool = False,
    as_json: bool = False,
    cwd: Path | None = None,
    prompt_fn: Callable[[str], str] | None = None,
) -> int:
    """Run the 30-second memory review inbox (JSON or interactive CLI)."""
    eff_days = days if days is not None else cfg.review.default_days
    eff_limit = limit if limit is not None else cfg.review.max_items

    if not no_sync:
        maybe_auto_sync(cfg, scope="all", cwd=cwd)

    sessions_scanned, pending = _collect_pending(cfg, days=eff_days, limit=eff_limit)

    if as_json:
        payload = {
            "days": eff_days,
            "sessions_scanned": sessions_scanned,
            "pending_count": len(pending),
            "items": [asdict(c) for c in pending],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    if not pending:
        print(f"[rotless review] Inbox clean ({sessions_scanned} session(s) scanned in last {eff_days}d).")
        return 0

    ask = prompt_fn or input
    print(f"[rotless review] {len(pending)} candidate(s) from {sessions_scanned} session(s) (last {eff_days}d):")

    for idx, cand in enumerate(pending, 1):
        print(f"\n--- [{idx}/{len(pending)}] ({cand.kind}) {cand.title} ---")
        print(f"Signal: {cand.signal_summary} | Tags: {', '.join(cand.tags)}")
        print(cand.body[:500])
        while True:
            try:
                choice = ask("\n[a]pprove  [l]ocal-save  [s]upersede  [e]dit  [i]gnore  [n]ext  [q]uit > ").strip().lower()
            except EOFError:
                return 0
            if choice in ("q", "quit"):
                return 0
            if choice in ("n", "next", ""):
                break
            if choice in ("i", "ignore"):
                _record_decision(cfg, cand.candidate_hash, cand.kind, "ignored")
                print("Ignored.")
                break
            if choice in ("a", "approve", "l", "local-save"):
                use_local = choice in ("l", "local-save")
                try:
                    res = _save_candidate(
                        cfg,
                        cand,
                        local=use_local,
                        cwd=cwd,
                        allow_redacted=not use_local,
                        force=False,
                    )
                    _record_decision(cfg, cand.candidate_hash, cand.kind, "approved", target_doc_id=res["id"])
                    print(f"Saved: {res['id']} -> {res['path']}")
                    break
                except (ValueError, DuplicateCardError) as exc:
                    _print_save_error(exc, use_local=use_local)
                    continue
            if choice in ("e", "edit"):
                edited = _edit_in_editor(cand)
                if not edited:
                    print("Edit cancelled or empty.")
                    continue
                e_title, e_tags, e_body = edited
                try:
                    dest = ask("Save edited card to [g]lobal / [l]ocal / [c]ancel [g] > ").strip().lower()
                except EOFError:
                    return 0
                if dest in ("c", "cancel"):
                    print("Edit cancelled.")
                    continue
                use_local = dest in ("l", "local")
                try:
                    res = _save_candidate(
                        cfg,
                        cand,
                        local=use_local,
                        cwd=cwd,
                        allow_redacted=not use_local,
                        force=not use_local,
                        title=e_title,
                        tags=e_tags,
                        body=e_body,
                    )
                    _record_decision(cfg, cand.candidate_hash, cand.kind, "approved", target_doc_id=res["id"])
                    print(f"Saved edited card: {res['id']} -> {res['path']}")
                    break
                except (ValueError, DuplicateCardError) as exc:
                    _print_save_error(exc, use_local=use_local)
                    continue
            if choice in ("s", "supersede"):
                old_id = ask("Old card id/prefix to supersede: ").strip()
                if not old_id:
                    continue
                try:
                    sup_res = supersede_card(
                        cfg,
                        old_id,
                        new_content=cand.body,
                        tags=cand.tags,
                        title=cand.title,
                        apply=True,
                        cwd=cwd,
                    )
                    new_id = str(sup_res.get("new_doc_id") or "")
                    _record_decision(cfg, cand.candidate_hash, cand.kind, "superseded", target_doc_id=new_id)
                    print(f"Superseded {sup_res['old_doc_id']} -> {new_id}")
                    break
                except (LookupError, ValueError) as exc:
                    print(f"Supersede failed: {exc}", file=sys.stderr)
                    continue
            print("Invalid choice. Use a/l/s/e/i/n/q.")
    return 0
