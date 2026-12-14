"""High-precision offline trace auditor over indexed cross-agent sessions."""

from __future__ import annotations

import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .fs_atomic import sha256_text
from .models import ReviewCandidate
from .text_utils import (
    parse_iso_datetime,
    redact_secrets,
    stitch_overlapping_chunks,
    strip_invisible_unicode,
)

_TURN_HEADER_RE = re.compile(r"^\[(\d+)\s*\|\s*([^|\]]+)\s*\|\s*(user|assistant)\]\s*$")
_ERROR_SIGNAL_RE = re.compile(
    r"(?:Command exited with code [1-9]\d*|Encountered error in tool execution|"
    r"(?:PermissionError|ModuleNotFoundError|FileNotFoundError|TimeoutError|OSError|ValueError|sqlite3\.OperationalError):|"
    r"Operation not permitted|Traceback \(most recent call last\))",
    re.IGNORECASE,
)
_EXIT_CODE_RE = re.compile(r"Command exited with code (\d+)", re.IGNORECASE)
_EN_CORRECTION_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bno,\s+(?:don['’]?t|do\s+not|never|use|stop|that['’]?s\s+wrong)\b", re.I),
    re.compile(r"\b(?:doesn['’]?t|didn['’]?t)\s+work\b|\bnot\s+working\b", re.I),
    re.compile(r"\b(?:stop\s+doing|never\s+(?:do|use|run|write))\b", re.I),
    re.compile(r"\bfailed\s+(?:again|still)\b|\buse\s+\S+\s+instead\b", re.I),
)
_ZH_CORRECTION_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:搞错了|改错了|理解错了|弄错了)"),
    re.compile(r"(?:不要|别)(?:直接|这样|乱改|改用|用这个|删|动)"),
    re.compile(r"(?:根本没用|没生效|还是报错|请改用)"),
)
_ASSISTANT_RESOLUTION_RE = re.compile(
    r"(?:Command exited with code 0|\ball tests passed\b|\bpassed\b|\bfixed\b|\bresolved\b|"
    r"已修复|(?:已|测试|验证|检查)通过|通过了|成功)",
    re.IGNORECASE,
)
_ASSISTANT_NEGATION_RE = re.compile(
    r"(?:\b(?:not\s+fixed|not\s+resolved|not\s+passed|0\s+passed|still\s+(?:failing|broken))\b|"
    r"(?:未修复|没修复|未通过|没通过|不通过|未成功|没成功|没有成功))",
    re.IGNORECASE,
)
_USER_CONFIRM_RE = re.compile(
    r"(?:\b(?:works\s+now|(?:it['’]?s|that['’]?s|now|is)\s+fixed|fixed\s+it)\b|(?:可以了|好了|通过了))",
    re.IGNORECASE,
)
_USER_QUESTION_RE = re.compile(r"[?？]|吗")
_USER_NEGATION_RE = re.compile(
    r"(?:\b(?:not\s+fixed|not\s+working|doesn['’]?t\s+work|didn['’]?t\s+work|still\s+(?:failing|broken|error))\b|"
    r"(?:没修好|还没好|没通过|不行|还是报错|没生效))",
    re.IGNORECASE,
)
_ASCII_ALNUM_RE = re.compile(r"[A-Za-z0-9]")
_CJK_CHAR_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")
_TODO_LESSON = "<!-- TODO: actionable defensive check to prevent recurrence -->"


def _split_chunk_turns(raw_text: str) -> list[tuple[int, str, str]]:
    turns: list[tuple[int, str, str]] = []
    cur_idx, cur_role, buf = 0, "", []
    for line in (raw_text or "").splitlines():
        m = _TURN_HEADER_RE.match(line.strip())
        if m:
            if cur_role and buf:
                turns.append((cur_idx, cur_role, "\n".join(buf).strip()))
            cur_idx, cur_role, buf = int(m.group(1)), m.group(3), []
        elif cur_role:
            buf.append(line)
    if cur_role and buf:
        turns.append((cur_idx, cur_role, "\n".join(buf).strip()))
    return turns


def _flatten_session_turns(chunks: list[Any]) -> list[tuple[int, str, str]]:
    """Stitch overlapping session chunks and deduplicate turns by turn_idx in first-seen order."""
    stitched = stitch_overlapping_chunks([str(ch["raw_text"]) for ch in chunks], max_overlap=400)
    turns: list[tuple[int, str, str]] = []
    seen_pos: dict[tuple[int, str], int] = {}
    for turn_idx, role, body in _split_chunk_turns(stitched):
        key = (turn_idx, role)
        prev_pos = seen_pos.get(key)
        if prev_pos is not None:
            prev_idx, prev_role, prev_body = turns[prev_pos]
            if body and body not in prev_body:
                merged = (
                    body
                    if prev_body in body
                    else stitch_overlapping_chunks([prev_body, body], max_overlap=400)
                )
                turns[prev_pos] = (prev_idx, prev_role, merged)
            continue
        seen_pos[key] = len(turns)
        turns.append((turn_idx, role, body))
    return turns


def _sanitize_snippet(text: str, max_chars: int | None = 280) -> str:
    """Strip invisible Unicode, redact secrets, collapse whitespace, and optionally cap length."""
    clean = redact_secrets(strip_invisible_unicode(text or ""))
    clean = re.sub(r"\s+", " ", clean).strip()
    if max_chars is None or len(clean) <= max_chars:
        return clean
    return clean[: max(0, max_chars - 1)].rstrip() + "…"


def _substance_score(text: str) -> int:
    """Measure substantive content weight (ASCII alnum=1, CJK char=2)."""
    return len(_ASCII_ALNUM_RE.findall(text)) + 2 * len(_CJK_CHAR_RE.findall(text))


def _has_error_sig(body: str, err_sig: str) -> bool:
    """Return True when the normalized error signature recurs in body."""
    if not err_sig:
        return False
    err_tail = err_sig.split(" | ", 1)[-1] if " | " in err_sig else ""
    for line in _extract_error_lines(body):
        norm = _normalize_error_sig(line)
        if norm == err_sig or err_sig in norm or (err_tail and (norm == err_tail or err_tail in norm)):
            return True
    return False


def _has_unresolved_error(clean_text: str) -> bool:
    """Return True if the last command exit code is non-zero or an error signal occurs after the last code 0."""
    exit_matches = list(_EXIT_CODE_RE.finditer(clean_text))
    if exit_matches:
        last_exit = exit_matches[-1]
        if int(last_exit.group(1)) != 0:
            return True
        return bool(_ERROR_SIGNAL_RE.search(clean_text, last_exit.end()))
    return bool(_ERROR_SIGNAL_RE.search(clean_text))


def _is_assistant_resolution(body: str) -> bool:
    """Return True if an assistant turn reports resolution with substantive context."""
    clean = _sanitize_snippet(body, max_chars=None)
    if len(clean) < 8 or not _ASSISTANT_RESOLUTION_RE.search(clean):
        return False
    if _ASSISTANT_NEGATION_RE.search(clean):
        return False
    if _has_unresolved_error(clean):
        return False
    remainder = _ASSISTANT_RESOLUTION_RE.sub(" ", clean)
    return _substance_score(remainder) >= 6


def _is_user_resolution_confirm(body: str) -> bool:
    """Return True if a user turn positively confirms resolution without negation or questions."""
    clean = strip_invisible_unicode(body or "").strip()
    if not clean or "<SYSTEM_MESSAGE>" in clean:
        return False
    if _USER_QUESTION_RE.search(clean):
        return False
    if detect_correction_lang(clean) is not None or _USER_NEGATION_RE.search(clean):
        return False
    return bool(_USER_CONFIRM_RE.search(clean))


def _find_preceding_assistant_action(
    turns: list[tuple[int, str, str]],
    err_pos: int,
    confirm_pos: int,
    err_sig: str,
) -> tuple[int, str] | None:
    """Locate the nearest substantive assistant action turn between err_pos and confirm_pos."""
    for prev_pos in range(confirm_pos - 1, err_pos, -1):
        prev_turn_idx, prev_role, prev_body = turns[prev_pos]
        if prev_role != "assistant":
            continue
        if _has_error_sig(prev_body, err_sig):
            continue
        clean = _sanitize_snippet(prev_body, max_chars=None)
        if _has_unresolved_error(clean):
            continue
        if len(clean) >= 8 and _substance_score(clean) >= 6:
            return prev_turn_idx, _sanitize_snippet(prev_body, max_chars=280)
    return None


def _find_paired_resolution(
    turns: list[tuple[int, str, str]],
    err_pos: int,
    err_sig: str,
    window: int = 6,
) -> tuple[int, str] | None:
    """Scan the next 1..window turns in the same session for a paired resolution."""
    end_pos = min(len(turns), err_pos + max(1, window) + 1)
    for pos in range(err_pos + 1, end_pos):
        turn_idx, role, body = turns[pos]
        if _has_error_sig(body, err_sig):
            continue
        if role == "assistant" and _is_assistant_resolution(body):
            return turn_idx, _sanitize_snippet(body, max_chars=280)
        if role == "user" and _is_user_resolution_confirm(body):
            paired = _find_preceding_assistant_action(turns, err_pos, pos, err_sig)
            if paired is not None:
                return paired
    return None


def _format_inline_code(text: str) -> str:
    runs = re.findall(r"`+", text)
    fence = "`" * (max((len(r) for r in runs), default=0) + 1)
    if text.startswith("`") or text.endswith("`") or (text.startswith(" ") and text.endswith(" ") and text.strip()):
        return f"{fence} {text} {fence}"
    return f"{fence}{text}{fence}"


def _build_evidence(
    source_session: str,
    trigger_turn: int,
    resolution_turn: int | None,
    signals: list[str],
) -> str:
    """Build the structured Evidence section for a review candidate."""
    turn_span = (
        f"turns `#{trigger_turn}` -> `#{resolution_turn}`"
        if resolution_turn is not None
        else f"turn `#{trigger_turn}`"
    )
    lines = [f"- Session: `{source_session}` ({turn_span})"]
    for sig_sample in signals:
        lines.append(f"- Signal: {_format_inline_code(sig_sample)}")
    return "\n".join(lines)


def _format_cle_body(cue: str, lesson: str, evidence: str) -> str:
    """Format a review candidate body around the Cue - Lesson - Evidence template."""
    lesson_block = lesson.strip() or _TODO_LESSON
    return f"## Cue\n{cue.strip()}\n\n## Lesson\n{lesson_block}\n\n## Evidence\n{evidence.strip()}"


def detect_correction_lang(text: str) -> str | None:
    """Return 'zh' or 'en' only when user turn contains a high-confidence correction signal."""
    clean = strip_invisible_unicode(text or "").strip()
    if len(clean) < 8 or "<SYSTEM_MESSAGE>" in clean:
        return None
    if any(rx.search(clean) for rx in _ZH_CORRECTION_RES):
        return "zh"
    if any(rx.search(clean) for rx in _EN_CORRECTION_RES):
        return "en"
    return None


def _normalize_error_sig(line: str) -> str:
    clean = redact_secrets(line).strip()
    clean = re.sub(r"\b\d+\b", "<N>", clean)
    clean = re.sub(r"([\"'`])[^\"'`]{1,120}\1", "<ARG>", clean)
    clean = re.sub(r"/[^\s:;,)\]]+", "<PATH>", clean)
    return re.sub(r"\s+", " ", clean).lower()[:120]


def _extract_error_lines(body: str) -> list[str]:
    lines = body.splitlines()
    hits: list[str] = []
    for idx, line in enumerate(lines):
        if not _ERROR_SIGNAL_RE.search(line):
            continue
        snippet = line.strip()
        if "Command exited with code" in snippet and idx + 1 < len(lines):
            nxt = lines[idx + 1].strip()
            if nxt:
                snippet = f"{snippet} | {nxt}"
        hits.append(redact_secrets(strip_invisible_unicode(snippet))[:220])
    return hits


def _prepare_project_filter(project_filter: str) -> tuple[str, Path | None]:
    clean = (project_filter or "").strip()
    if not clean:
        return "", None
    if "/" in clean or "\\" in clean:
        try:
            return "", Path(clean).expanduser().resolve()
        except (OSError, ValueError):
            return "", Path(clean)
    return clean.lower(), None


def _matches_project_filter(source_ref: str, name_filter: str, path_filter: Path | None) -> bool:
    if not name_filter and path_filter is None:
        return True
    ref = (source_ref or "").strip()
    if not ref:
        return False
    if path_filter is not None:
        try:
            ref_path = Path(ref).expanduser().resolve()
            return ref_path == path_filter or ref_path.is_relative_to(path_filter)
        except (OSError, ValueError):
            return False
    parts = [p.lower() for p in Path(ref.replace("\\", "/")).parts]
    return name_filter in parts


def _build_correction_candidate(
    turns: list[tuple[int, str, str]],
    pos: int,
    *,
    lang: str,
    src_session: str,
    src_agent: str,
    src_ref: str,
    chash: str,
    safe_snip: str,
) -> ReviewCandidate:
    """Build a Cue - Lesson - Evidence ReviewCandidate for an explicit user correction."""
    turn_idx = turns[pos][0]
    paired = _find_paired_resolution(turns, pos, "", window=6)
    res_turn = paired[0] if paired is not None else None
    lesson = paired[1] if paired is not None else ""
    cue = f"User correction ({lang}): {safe_snip}"
    evidence = _build_evidence(src_session, turn_idx, res_turn, [safe_snip])
    body = _format_cle_body(cue, lesson, evidence)
    summary = (
        f"user correction ({lang}) in {src_session}#{turn_idx} (paired fix at turn #{res_turn})"
        if res_turn is not None
        else f"user correction ({lang}) in {src_session}#{turn_idx}"
    )
    return ReviewCandidate(
        candidate_hash=chash,
        kind="correction",
        title=f"Avoid pitfall: {safe_snip[:64]}",
        body=body,
        tags=["pitfall", src_agent],
        source_session=src_session,
        source_ref=src_ref,
        signal_summary=summary,
        count=1,
        session_count=1,
        cue=cue,
        lesson=lesson,
        evidence=evidence,
        resolution_turn=res_turn,
    )


def _record_error_occurrence(
    err_buckets: dict[str, dict[str, Any]],
    turns: list[tuple[int, str, str]],
    pos: int,
    err_line: str,
    *,
    src_session: str,
    src_agent: str,
    src_ref: str,
) -> None:
    """Accumulate an error signature occurrence and pair any in-session resolution."""
    turn_idx = turns[pos][0]
    sig = _normalize_error_sig(err_line)
    bucket = err_buckets.setdefault(
        sig,
        {
            "signature": sig,
            "count": 0,
            "sessions": set(),
            "samples": [],
            "source": src_agent,
            "source_session": src_session,
            "source_ref": src_ref,
            "error_turn": turn_idx,
            "resolution": "",
            "resolution_turn": None,
            "resolution_distance": None,
        },
    )
    bucket["count"] += 1
    bucket["sessions"].add(src_session)
    if len(bucket["samples"]) < 3 and err_line not in bucket["samples"]:
        bucket["samples"].append(err_line)

    paired = _find_paired_resolution(turns, pos, sig, window=6)
    if paired is None:
        return
    res_turn, res_snippet = paired
    dist = max(0, res_turn - turn_idx)
    if not bucket["resolution"] or (
        bucket["source_session"] == src_session
        and bucket["resolution_distance"] is not None
        and dist < bucket["resolution_distance"]
    ):
        bucket["resolution"] = res_snippet
        bucket["resolution_turn"] = res_turn
        bucket["error_turn"] = turn_idx
        bucket["resolution_distance"] = dist
        bucket["source"] = src_agent
        bucket["source_session"] = src_session
        bucket["source_ref"] = src_ref


def _build_error_cluster_candidate(bucket: dict[str, Any]) -> ReviewCandidate:
    """Build a Cue - Lesson - Evidence ReviewCandidate for a recurring error cluster."""
    sig = str(bucket["signature"])
    samples = list(bucket["samples"])
    first_sample = samples[0]
    session_count = len(bucket["sessions"])
    count = int(bucket["count"])
    src_session = str(bucket["source_session"])
    err_turn = int(bucket["error_turn"])
    res_turn = bucket["resolution_turn"]
    lesson = str(bucket["resolution"] or "")

    cue = f"Recurring failure ({count}x across {session_count} session(s)): {first_sample}"
    evidence = _build_evidence(src_session, err_turn, res_turn, samples)
    body = _format_cle_body(cue, lesson, evidence)
    summary = (
        f"{count}x across {session_count} session(s) (paired fix at turn #{res_turn})"
        if res_turn is not None
        else f"{count}x across {session_count} session(s)"
    )
    chash = sha256_text(f"error_cluster:{sig}")[:16]
    return ReviewCandidate(
        candidate_hash=chash,
        kind="error_cluster",
        title=f"Recurring failure: {first_sample[:60]}",
        body=body,
        tags=["debugging", str(bucket["source"])],
        source_session=src_session,
        source_ref=str(bucket["source_ref"]),
        signal_summary=summary,
        count=count,
        session_count=session_count,
        cue=cue,
        lesson=lesson,
        evidence=evidence,
        resolution_turn=res_turn,
    )


def scan_candidates(
    conn: sqlite3.Connection,
    *,
    days: int = 14,
    limit: int = 20,
    min_error_count: int = 2,
    source: str = "",
    project_root: str = "",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Deterministically extract high-confidence error clusters and explicit user corrections."""
    ref_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    cutoff = ref_now - timedelta(days=max(1, days))
    src_filter = (source or "").strip().lower()
    name_filter, path_filter = _prepare_project_filter(project_root)

    doc_rows = conn.execute(
        "SELECT doc_id, source, title, source_session, source_ref, updated_at "
        "FROM documents WHERE scope = 'session' ORDER BY updated_at DESC"
    ).fetchall()
    recent_docs = [
        r
        for r in doc_rows
        if (dt := parse_iso_datetime(r["updated_at"])) is not None
        and dt >= cutoff
        and (not src_filter or str(r["source"] or "").strip().lower() == src_filter)
        and _matches_project_filter(str(r["source_ref"] or ""), name_filter, path_filter)
    ]

    err_buckets: dict[str, dict[str, Any]] = {}
    corrections: list[ReviewCandidate] = []
    seen_corr_hashes: set[str] = set()

    for doc in recent_docs:
        src_session = str(doc["source_session"] or "")
        src_agent = str(doc["source"] or "session")
        src_ref = strip_invisible_unicode(redact_secrets(str(doc["source_ref"] or ""))).strip()
        chunks = conn.execute(
            "SELECT raw_text FROM chunks WHERE doc_id = ? ORDER BY chunk_idx ASC",
            (doc["doc_id"],),
        ).fetchall()
        turns = _flatten_session_turns(chunks)
        for pos, (_turn_idx, role, body) in enumerate(turns):
            if role == "user":
                lang = detect_correction_lang(body)
                if not lang:
                    continue
                safe_snip = _sanitize_snippet(body, max_chars=280)
                chash = sha256_text(f"correction:{safe_snip.lower()[:100]}")[:16]
                if chash in seen_corr_hashes:
                    continue
                seen_corr_hashes.add(chash)
                corrections.append(
                    _build_correction_candidate(
                        turns,
                        pos,
                        lang=lang,
                        src_session=src_session,
                        src_agent=src_agent,
                        src_ref=src_ref,
                        chash=chash,
                        safe_snip=safe_snip,
                    )
                )
            elif role == "assistant":
                for err_line in _extract_error_lines(body):
                    _record_error_occurrence(
                        err_buckets,
                        turns,
                        pos,
                        err_line,
                        src_session=src_session,
                        src_agent=src_agent,
                        src_ref=src_ref,
                    )

    sorted_buckets = sorted(
        (b for b in err_buckets.values() if b["count"] >= min_error_count),
        key=lambda x: (not bool(x["resolution"]), -len(x["sessions"]), -x["count"], x["signature"]),
    )
    candidates = [_build_error_cluster_candidate(b) for b in sorted_buckets]
    candidates.extend(corrections)
    return {
        "days": days,
        "sessions_scanned": len(recent_docs),
        "candidates": candidates[:limit],
    }
