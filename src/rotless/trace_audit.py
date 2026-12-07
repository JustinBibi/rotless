"""High-precision offline trace auditor over indexed cross-agent sessions."""

from __future__ import annotations

import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .fs_atomic import sha256_text
from .models import ReviewCandidate
from .text_utils import parse_iso_datetime, redact_secrets, strip_invisible_unicode

_TURN_HEADER_RE = re.compile(r"^\[(\d+)\s*\|\s*([^|\]]+)\s*\|\s*(user|assistant)\]\s*$")
_ERROR_SIGNAL_RE = re.compile(
    r"(?:Command exited with code [1-9]\d*|Encountered error in tool execution|"
    r"(?:PermissionError|ModuleNotFoundError|FileNotFoundError|TimeoutError|OSError|ValueError|sqlite3\.OperationalError):|"
    r"Operation not permitted|Traceback \(most recent call last\))",
    re.IGNORECASE,
)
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
        for ch in chunks:
            for turn_idx, role, body in _split_chunk_turns(str(ch["raw_text"])):
                if role == "user":
                    lang = detect_correction_lang(body)
                    if not lang:
                        continue
                    safe_snip = redact_secrets(strip_invisible_unicode(body)).replace("\n", " ").strip()[:280]
                    chash = sha256_text(f"correction:{safe_snip.lower()[:100]}")[:16]
                    if chash in seen_corr_hashes:
                        continue
                    seen_corr_hashes.add(chash)
                    corrections.append(
                        ReviewCandidate(
                            candidate_hash=chash,
                            kind="correction",
                            title=f"Avoid pitfall: {safe_snip[:64]}",
                            body=f"Observed explicit user correction in {src_session} (turn #{turn_idx}):\n\n> {safe_snip}",
                            tags=["pitfall", src_agent],
                            source_session=src_session,
                            source_ref=src_ref,
                            signal_summary=f"user correction ({lang}) in {src_session}#{turn_idx}",
                            count=1,
                            session_count=1,
                        )
                    )
                elif role == "assistant":
                    for err_line in _extract_error_lines(body):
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
                            },
                        )
                        bucket["count"] += 1
                        bucket["sessions"].add(src_session)
                        if len(bucket["samples"]) < 3 and err_line not in bucket["samples"]:
                            bucket["samples"].append(err_line)

    candidates: list[ReviewCandidate] = []
    sorted_buckets = sorted(
        (b for b in err_buckets.values() if b["count"] >= min_error_count),
        key=lambda x: (-len(x["sessions"]), -x["count"], x["signature"]),
    )
    for bucket in sorted_buckets:
        sig = str(bucket["signature"])
        sample_block = "\n".join(f"- `{s}`" for s in bucket["samples"])
        chash = sha256_text(f"error_cluster:{sig}")[:16]
        candidates.append(
            ReviewCandidate(
                candidate_hash=chash,
                kind="error_cluster",
                title=f"Recurring failure: {bucket['samples'][0][:60]}",
                body=f"Repeated failure detected ({bucket['count']}x across {len(bucket['sessions'])} session(s)):\n\n{sample_block}",
                tags=["debugging", str(bucket["source"])],
                source_session=str(bucket["source_session"]),
                source_ref=str(bucket["source_ref"]),
                signal_summary=f"{bucket['count']}x across {len(bucket['sessions'])} session(s)",
                count=int(bucket["count"]),
                session_count=len(bucket["sessions"]),
            )
        )

    candidates.extend(corrections)
    return {
        "days": days,
        "sessions_scanned": len(recent_docs),
        "candidates": candidates[:limit],
    }
