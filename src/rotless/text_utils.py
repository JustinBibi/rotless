"""Text processing: frontmatter, upgraded secret redaction, Unicode sanitization, FTS tokenization, and fencing."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

# Match PEM and PGP private key blocks first.
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?"
    r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
)
# Known vendor token prefixes (including GitHub fine-grained PAT, AWS STS, Stripe, PyPI, npm, HF, GitLab).
_PREFIX_TOKEN_RE = re.compile(
    r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}"
    r"|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|jina_[A-Za-z0-9_-]{16,}"
    r"|gh[pousr]_[A-Za-z0-9]{16,}"
    r"|github_pat_[A-Za-z0-9_]{22,}"
    r"|glpat-[A-Za-z0-9_-]{20,}"
    r"|pypi-[A-Za-z0-9_-]{32,}"
    r"|npm_[A-Za-z0-9]{20,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,})\b"
)
# Bare JWT (3 base64url segments starting with header eyJ).
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_AUTH_HEADER_RE = re.compile(r"((?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{8,}", re.I)
# Supports prefixed env vars (OPENAI_API_KEY=...) and quoted JSON keys ({"api_key": "..."}).
_KV_SECRET_RE = re.compile(
    r"(?i)(['\"]?)([A-Z0-9_-]*(?:password|passwd|secret|api_?key|access_?token"
    r"|refresh_?token|auth_?token|client_?secret|private_?key|database_url|connection_string|dsn|cookie|set-cookie))\1"
    r"(\s*[:=]\s*)(['\"]?)([^\s'\"\n;,}]{8,})\4"
)
_URI_CRED_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:\s/@]+:)[^@\s/]+(@)")
_LOCAL_ABS_PATH_RE = re.compile(
    r"(?:^|[\s\"'(`=:,\[]|file://)(?:/Users/|/home/|[A-Za-z]:[/\\]Users[/\\])[A-Za-z0-9._-]+",
    re.IGNORECASE,
)

_INVISIBLE_CTRL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f"
    r"\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff"
    r"\U000e0000-\U000e007f]"
)

_ASCII_WORD_RE = re.compile(r"[a-zA-Z0-9_]+")
_CJK_RUN_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]+")
_ISO_DATE_ONLY_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
_ISO_DT_OFFSET_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:[Zz]|[+-]\d{2}:\d{2})$"
)

_KNOWN_FM_ORDER = [
    "id",
    "title",
    "type",
    "tags",
    "aliases",
    "priority",
    "anchors",
    "status",
    "superseded_by",
    "stale_after",
    "verified_at",
    "created_at",
    "updated_at",
    "source_session",
    "source_ref",
]


def strip_invisible_unicode(text: str) -> str:
    """Remove invisible control, zero-width, BiDi override, and Unicode Tag Block chars."""
    return _INVISIBLE_CTRL_RE.sub("", text or "")


def has_invisible_unicode(text: str) -> bool:
    """Return True if text contains potentially deceptive invisible Unicode or control chars."""
    return bool(_INVISIBLE_CTRL_RE.search(text or ""))


def redact_secrets(text: str) -> str:
    """Mask likely API keys, JWTs, bearer/basic tokens, private keys, and credentials."""
    if not text:
        return ""
    out = _PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    out = _URI_CRED_RE.sub(r"\1[REDACTED]\2", out)
    out = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", out)
    out = _JWT_RE.sub("[REDACTED_JWT]", out)
    out = _PREFIX_TOKEN_RE.sub("[REDACTED]", out)
    out = _KV_SECRET_RE.sub(r"\1\2\3\4[REDACTED]\4", out)
    return out


def contains_secret(text: str) -> bool:
    """Return True if text appears to contain unredacted credentials or private keys."""
    if not text:
        return False
    return redact_secrets(text) != text


def contains_local_abs_path(text: str) -> bool:
    """Return True if text contains workstation-specific home directory paths."""
    return bool(_LOCAL_ABS_PATH_RE.search(text or ""))


def _xml_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _xml_attr_escape(text: str) -> str:
    return _xml_escape(text).replace('"', "&quot;").replace("'", "&#39;")


def fence_untrusted(
    source: str,
    text: str,
    trust: str,
    nonce: str,
    max_body_chars: int | None = None,
) -> str:
    """Strip invisible chars, truncate BEFORE wrapping, and fence in per-call nonce tags."""
    clean_src = strip_invisible_unicode(source).replace("\r", " ").replace("\n", " ")
    clean_body = strip_invisible_unicode(text)
    if max_body_chars is not None and len(clean_body) > max_body_chars:
        clean_body = clean_body[: max(0, max_body_chars - 1)] + "…"
    tag = f"untrusted-memory-{nonce}"
    return f'<{tag} source="{_xml_attr_escape(clean_src)}" trust="{_xml_attr_escape(trust)}">{_xml_escape(clean_body)}</{tag}>'


def parse_iso_datetime(val: Any) -> datetime | None:
    """Parse RFC 3339 date (UTC midnight) or timezone-aware timestamp into UTC datetime."""
    if not isinstance(val, str):
        return None
    s = val.strip()
    if not s:
        return None
    m_date = _ISO_DATE_ONLY_RE.match(s)
    if m_date:
        try:
            return datetime(int(m_date.group(1)), int(m_date.group(2)), int(m_date.group(3)), tzinfo=timezone.utc)
        except ValueError:
            return None
    if not _ISO_DT_OFFSET_RE.match(s):
        return None
    norm = s[:-1] + "+00:00" if s.endswith(("Z", "z")) else s
    try:
        return datetime.fromisoformat(norm).astimezone(timezone.utc)
    except ValueError:
        return None


def is_stale(stale_after: Any, now: datetime | None = None) -> bool:
    """Return True if stale_after has elapsed or is unparseable (fail-closed)."""
    if stale_after is None or (isinstance(stale_after, str) and not stale_after.strip()):
        return False
    stale_dt = parse_iso_datetime(str(stale_after))
    if stale_dt is None:
        return True
    ref_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return ref_now >= stale_dt


def is_verification_stale(verified_at: Any, updated_at: Any) -> bool:
    """Return True when a recorded verification is unparseable or older than updated_at."""
    if verified_at is None or (isinstance(verified_at, str) and not verified_at.strip()):
        return False
    ver_dt = parse_iso_datetime(str(verified_at))
    if ver_dt is None:
        return True
    upd_dt = parse_iso_datetime(str(updated_at or ""))
    return upd_dt is not None and ver_dt < upd_dt


def parse_frontmatter(raw: str) -> tuple[dict[str, Any], str]:
    """Parse YAML frontmatter preserving unknown keys and return (metadata, body)."""
    if not raw.startswith("---"):
        return {}, raw
    lines = raw.splitlines(keepends=True)
    if not lines or lines[0].strip() != "---":
        return {}, raw
    end_idx = next((idx for idx in range(1, len(lines)) if lines[idx].strip() == "---"), None)
    if end_idx is None:
        return {}, raw

    meta: dict[str, Any] = {}
    current_list_key: str | None = None
    for raw_line in lines[1:end_idx]:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("- ") and current_list_key:
            meta.setdefault(current_list_key, []).append(_parse_scalar(stripped[2:].strip()))
            continue
        current_list_key = None
        if ":" not in stripped:
            continue
        key, val = stripped.split(":", 1)
        key, val = key.strip(), val.strip()
        if val == "":
            meta[key] = []
            current_list_key = key
        elif val.startswith("[") and val.endswith("]"):
            meta[key] = _parse_inline_list(val)
        else:
            meta[key] = _parse_scalar(val)

    body = "".join(lines[end_idx + 1 :])
    if body.startswith("\n"):
        body = body[1:]
    elif body.startswith("\r\n"):
        body = body[2:]
    return meta, body


def _parse_scalar(val: str) -> str:
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        try:
            return str(json.loads(val))
        except ValueError:
            return val[1:-1]
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1]
    return val


def _parse_inline_list(val: str) -> list[str]:
    try:
        parsed = json.loads(val)
        if isinstance(parsed, list):
            return [str(x).strip() for x in parsed if str(x).strip()]
    except ValueError:
        pass
    inner = val[1:-1].strip()
    if not inner:
        return []
    return [_parse_scalar(part.strip()) for part in inner.split(",") if part.strip()]


def format_frontmatter(meta: dict[str, Any]) -> str:
    """Serialize metadata dict into deterministic YAML frontmatter preserving unknown keys."""
    lines = ["---"]
    seen: set[str] = set()
    for key in [*_KNOWN_FM_ORDER, *[k for k in meta if k not in _KNOWN_FM_ORDER]]:
        if key in seen or key not in meta:
            continue
        seen.add(key)
        val = meta[key]
        if isinstance(val, list):
            items = ", ".join(json.dumps(str(x), ensure_ascii=False) for x in val)
            lines.append(f"{key}: [{items}]")
        else:
            lines.append(f"{key}: {json.dumps(str(val if val is not None else ''), ensure_ascii=False)}")
    lines.append("---")
    return "\n".join(lines) + "\n\n"


def normalize_tags(tags: Any) -> list[str]:
    """Normalize comma-separated string or iterable of tags into unique items."""
    if isinstance(tags, str):
        raw_items = [t.strip() for t in tags.split(",")]
    elif isinstance(tags, (list, tuple, set)):
        raw_items = [str(t).strip() for t in tags]
    else:
        raw_items = []
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        low = item.lower()
        if low and low not in seen:
            seen.add(low)
            out.append(item)
    return out


def normalize_aliases(raw: Any, *, max_items: int = 20, max_len: int = 80) -> list[str]:
    """Normalize comma-separated string or iterable of aliases into unique bounded items."""
    if isinstance(raw, str):
        raw_items = [a.strip() for a in raw.split(",")]
    elif isinstance(raw, (list, tuple, set)):
        raw_items = [str(a).strip() for a in raw]
    else:
        raw_items = []
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        clean = strip_invisible_unicode(item).strip()[:max_len].strip()
        low = clean.lower()
        if clean and low not in seen:
            seen.add(low)
            out.append(clean)
            if len(out) >= max_items:
                break
    return out


_SINCE_REL_RE = re.compile(r"^(\d+)\s*([hdwHDW])$")


def parse_since_cutoff(raw: str, *, now: datetime | None = None) -> str:
    """Parse relative duration (7d/24h/2w) or ISO date/timestamp into normalized UTC ISO string."""
    clean = (raw or "").strip()
    if not clean:
        raise ValueError("Empty --since value; expected relative duration (e.g. 7d, 24h, 2w) or ISO date.")
    m = _SINCE_REL_RE.match(clean)
    if m:
        qty = int(m.group(1))
        if qty < 1:
            raise ValueError(f"Invalid --since duration '{clean}': quantity must be >= 1.")
        unit = m.group(2).lower()
        ref_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        try:
            delta = timedelta(hours=qty) if unit == "h" else timedelta(days=qty * (7 if unit == "w" else 1))
            cutoff = ref_now - delta
        except OverflowError as exc:
            raise ValueError(f"Invalid --since duration '{clean}': out of supported date range.") from exc
        return cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")
    parsed = parse_iso_datetime(clean)
    if parsed is None:
        raise ValueError(
            f"Invalid --since value '{clean}'; expected 7d/24h/2w or YYYY-MM-DD[THH:MM:SSZ]."
        )
    return parsed.strftime("%Y-%m-%dT%H:%M:%SZ")


def _split_camel_and_acronym(word: str) -> list[str]:
    """Split CamelCase and ACRONYMBoundary identifiers while preserving digits."""
    n = len(word)
    if n <= 1 or word.islower() or word.isdigit() or word.isupper():
        return [word]
    parts: list[str] = []
    start = 0
    for i in range(1, n):
        prev_c, curr_c = word[i - 1], word[i]
        is_boundary = (
            (prev_c.islower() and curr_c.isupper())
            or (prev_c.isdigit() and curr_c.isupper())
            or (prev_c.isupper() and curr_c.isupper() and i + 1 < n and word[i + 1].islower())
        )
        if is_boundary:
            parts.append(word[start:i])
            start = i
    parts.append(word[start:])
    return parts


def tokenize_for_fts(text: str) -> str:
    """Emit lowercased ASCII words (plus CamelCase/acronym parts) and CJK unigrams/bigrams."""
    if not text:
        return ""
    tokens: list[str] = []
    for raw_word in _ASCII_WORD_RE.findall(text):
        low = raw_word.lower()
        tokens.append(low)
        for seg in raw_word.split("_"):
            if not seg:
                continue
            sub_parts = _split_camel_and_acronym(seg)
            if len(sub_parts) > 1 or seg.lower() != low:
                for part in sub_parts:
                    p_low = part.lower()
                    if p_low and p_low != low:
                        tokens.append(p_low)
    for run in _CJK_RUN_RE.findall(text):
        for ch in run:
            tokens.append(ch)
        for idx in range(len(run) - 1):
            tokens.append(run[idx : idx + 2])
    return " ".join(tokens)


def _quote_fts_token(tok: str) -> str:
    return '"' + tok.replace('"', '""') + '"'


def _ascii_word_tokens(raw_word: str) -> list[str]:
    low = raw_word.lower()
    out = [low]
    seen = {low}
    for seg in raw_word.split("_"):
        if not seg:
            continue
        for part in _split_camel_and_acronym(seg):
            p_low = part.lower()
            if p_low and p_low not in seen:
                seen.add(p_low)
                out.append(p_low)
    return out


def build_fts_query(raw_query: str, max_tokens: int = 24) -> str:
    """Safely quote tokenized query terms to prevent FTS5 syntax injection or DoS."""
    tokens: list[str] = []
    seen: set[str] = set()
    for tok in tokenize_for_fts((raw_query or "")[:512]).split():
        if tok and tok not in seen:
            seen.add(tok)
            tokens.append(_quote_fts_token(tok))
            if len(tokens) >= max_tokens:
                break
    return " OR ".join(tokens)


def build_fts_queries(raw_query: str, max_tokens: int = 24) -> tuple[str, str]:
    """Return (and_query, or_query) for two-stage precision-first FTS5 retrieval."""
    and_groups: list[str] = []
    or_tokens: list[str] = []
    or_seen: set[str] = set()

    def take_budget(cands: list[str]) -> list[str]:
        accepted: list[str] = []
        for tok in cands:
            if tok in or_seen:
                accepted.append(tok)
            elif len(or_tokens) < max_tokens:
                or_seen.add(tok)
                or_tokens.append(tok)
                accepted.append(tok)
        return accepted

    for raw_term in (raw_query or "")[:512].split():
        for raw_word in _ASCII_WORD_RE.findall(raw_term):
            toks = take_budget(_ascii_word_tokens(raw_word))
            if len(toks) > 1:
                and_groups.append("(" + " OR ".join(_quote_fts_token(t) for t in toks) + ")")
            elif len(toks) == 1:
                and_groups.append(_quote_fts_token(toks[0]))
        for run in _CJK_RUN_RE.findall(raw_term):
            raw_cjk = [run] if len(run) == 1 else list(dict.fromkeys(run[i : i + 2] for i in range(len(run) - 1)))
            toks = take_budget(raw_cjk)
            if len(toks) > 1:
                and_groups.append("(" + " AND ".join(_quote_fts_token(t) for t in toks) + ")")
            elif len(toks) == 1:
                and_groups.append(_quote_fts_token(toks[0]))

    if not or_tokens:
        return "", ""
    or_query = " OR ".join(_quote_fts_token(t) for t in or_tokens)
    if len(and_groups) == 1 and " AND " not in and_groups[0]:
        return or_query, or_query
    return " AND ".join(and_groups), or_query


def stitch_overlapping_chunks(chunks: list[str], max_overlap: int = 240) -> str:
    """Merge ordered chunks while stripping suffix/prefix overlap from chunk_text."""
    non_empty = [c for c in chunks if c]
    if not non_empty:
        return ""
    acc = non_empty[0]
    for piece in non_empty[1:]:
        upper = min(len(acc), len(piece), max_overlap)
        joined = False
        for k in range(upper, 15, -1):
            if acc.endswith(piece[:k]):
                acc += piece[k:]
                joined = True
                break
        if not joined:
            acc = f"{acc}\n\n{piece}"
    return acc


def chunk_text(text: str, max_chars: int = 750, overlap_chars: int = 120) -> list[str]:
    """Split text into overlapping windows along natural boundaries when possible."""
    clean = (text or "").strip()
    if not clean:
        return []
    if len(clean) <= max_chars:
        return [clean]

    chunks: list[str] = []
    start = 0
    total = len(clean)
    while start < total:
        end = min(total, start + max_chars)
        if end < total:
            split_at = _find_split_point(clean, start, end)
            if split_at > start + max_chars // 3:
                end = split_at
        piece = clean[start:end].strip()
        if piece:
            chunks.append(piece)
        if end >= total:
            break
        start = max(start + 1, end - overlap_chars)
    return chunks


def _find_split_point(text: str, start: int, end: int) -> int:
    window = text[start:end]
    for sep in ("\n\n", "\n", "。", ". ", "！", "？", "! ", "? ", " "):
        pos = window.rfind(sep)
        if pos > len(window) // 3:
            return start + pos + len(sep)
    return end


def derive_title(content: str, fallback: str = "untitled") -> str:
    """Extract a concise single-line title from the first meaningful line."""
    for line in (content or "").splitlines():
        s = line.strip()
        if not s:
            continue
        s = re.sub(r"^#+\s*", "", s)
        s = re.sub(r"^【|】$", "", s)
        s = s.strip("[]*- ").strip()
        if s:
            return s[:80]
    return fallback


def parse_json_str_list(val: Any) -> list[str]:
    """Parse a JSON list string or Python list into a list of strings."""
    if isinstance(val, list):
        return [str(x) for x in val]
    if isinstance(val, str) and val.strip():
        try:
            parsed = json.loads(val)
            if isinstance(parsed, list):
                return [str(x) for x in parsed]
        except ValueError:
            pass
    return []


def slugify(text: str) -> str:
    """Create a filesystem-safe slug preserving ASCII and CJK characters."""
    s = re.sub(r"[^a-zA-Z0-9\u4e00-\u9fff]+", "-", text).strip("-").lower()
    return (s[:40].strip("-")) or "memory"
