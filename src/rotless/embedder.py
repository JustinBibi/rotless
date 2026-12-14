"""Pure-stdlib OpenAI-compatible embedding and rerank HTTP client (Layer 2)."""

from __future__ import annotations

import email.utils
import http.client
import ipaddress
import json
import math
import os
import random
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable

from . import __version__
from .config import EmbeddingConfig, RerankConfig
from .text_utils import redact_secrets

_MAX_RESPONSE_BYTES = 16 * 1024 * 1024  # 16 MiB safety bound for untrusted endpoint payloads.
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_RETRYABLE_HTTP_CODES = frozenset({429, 502, 503, 504})
_RETRY_BASE_SEC = 1.0
_RETRY_BACKOFF_CAP_SEC = 30.0
_MAX_RETRY_WAIT_SEC = 60.0


class RetrievalBackendError(RuntimeError):
    """Raised when an embedding or rerank endpoint fails, times out, or returns invalid data."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject HTTP 3xx redirects so Authorization headers and unredacted loopback payloads never leak."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        if fp is not None:
            fp.close()
        raise RetrievalBackendError(f"Refusing HTTP {code} redirect from {req.full_url}.")


def is_loopback_url(url: str) -> bool:
    """Return True if url targets a local loopback address (127.0.0.1, localhost, ::1)."""
    parsed = urllib.parse.urlparse(url.strip())
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False
    if host in _LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _validate_http_url(url: str, label: str) -> str:
    clean = (url or "").strip()
    if not clean:
        raise RetrievalBackendError(f"{label} base_url is empty.")
    parsed = urllib.parse.urlparse(clean)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise RetrievalBackendError(f"Unsupported {label} URL '{clean}'; expected http:// or https://.")
    return clean


def _resolve_api_key(api_key_env: str, *, has_forbidden_api_key: bool) -> str:
    if has_forbidden_api_key:
        raise RetrievalBackendError(
            "Refusing endpoint call: raw 'api_key' in config.toml is forbidden; use 'api_key_env'."
        )
    env_name = (api_key_env or "").strip()
    if not env_name:
        return ""
    val = os.environ.get(env_name, "").strip()
    if not val:
        raise RetrievalBackendError(f"API key environment variable '{env_name}' is not set.")
    return val


def _normalize_embeddings_url(base_url: str) -> str:
    clean = _validate_http_url(base_url, "embedding").rstrip("/")
    if clean.endswith("/embeddings"):
        return clean
    return f"{clean}/embeddings"


def _normalize_rerank_url(base_url: str) -> str:
    clean = _validate_http_url(base_url, "rerank").rstrip("/")
    if clean.endswith("/v1"):
        return f"{clean}/rerank"
    return clean


def _l2_normalize(vec: list[float]) -> list[float]:
    if not vec:
        raise RetrievalBackendError("Endpoint returned an empty embedding vector.")
    floats = [float(x) for x in vec]
    if not all(math.isfinite(x) for x in floats):
        raise RetrievalBackendError("Endpoint returned non-finite embedding value.")
    norm = math.sqrt(sum(x * x for x in floats))
    if norm <= 0.0 or not math.isfinite(norm):
        raise RetrievalBackendError("Endpoint returned zero-norm embedding vector.")
    return [x / norm for x in floats]


def _parse_retry_after(header_val: str | None) -> float | None:
    """Parse an HTTP Retry-After header (numeric delta-seconds or HTTP-Date) into seconds."""
    if not header_val:
        return None
    clean = header_val.strip()
    if not clean:
        return None
    try:
        secs = float(clean)
    except ValueError:
        secs = None
    if secs is not None:
        return secs if math.isfinite(secs) and secs >= 0.0 else None

    try:
        dt = email.utils.parsedate_to_datetime(clean)
        if dt is None:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = (dt.astimezone(timezone.utc) - datetime.now(timezone.utc)).total_seconds()
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    return delta if math.isfinite(delta) else None


def _compute_retry_wait(code: int, attempt: int, retry_header: str | None) -> float:
    """Resolve wait duration from Retry-After (with hard cap) or capped exponential backoff."""
    parsed_wait = _parse_retry_after(retry_header)
    if parsed_wait is not None:
        if parsed_wait > _MAX_RETRY_WAIT_SEC:
            raise RetrievalBackendError(
                f"HTTP {code} Retry-After ({int(round(parsed_wait))}s) exceeds "
                f"{int(_MAX_RETRY_WAIT_SEC)}s cap; checkpoint saved, retry later."
            )
        return max(0.0, parsed_wait)
    # Non-cryptographic jitter spreads concurrent retry attempts on rate-limited endpoints.
    jitter = random.uniform(0.0, 0.5)  # noqa: S311
    return min(_RETRY_BASE_SEC * (2**attempt) + jitter, _RETRY_BACKOFF_CAP_SEC)


def _post_json(
    url: str,
    payload: dict[str, Any],
    *,
    timeout_sec: float,
    api_key: str,
    max_retries: int = 0,
    on_retry: Callable[[int, int, float, str], None] | None = None,
    sleep_fn: Callable[[float], None] | None = None,
) -> dict[str, Any]:
    eff_sleep = time.sleep if sleep_fn is None else sleep_fn
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": f"rotless/{__version__}",
    }
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    # Bypass HTTP_PROXY/HTTPS_PROXY for loopback endpoints and refuse all HTTP redirects.
    handlers: list[urllib.request.BaseHandler] = [_NoRedirectHandler()]
    if is_loopback_url(url):
        handlers.append(urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)

    retries = max(0, max_retries)
    raw = b""
    for attempt in range(retries + 1):
        # URL scheme is validated as http/https in _validate_http_url before reaching _post_json.
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")  # noqa: S310
        try:
            # URL scheme was explicitly restricted to http/https in _validate_http_url.
            with opener.open(req, timeout=timeout_sec) as resp:  # noqa: S310
                raw = resp.read(_MAX_RESPONSE_BYTES + 1)
            break
        except urllib.error.HTTPError as exc:
            code = exc.code
            reason = exc.reason
            retry_hdr = exc.headers.get("Retry-After") if exc.headers is not None else None
            exc.close()
            if code in _RETRYABLE_HTTP_CODES and attempt < retries:
                wait_sec = _compute_retry_wait(code, attempt, retry_hdr)
                if on_retry is not None:
                    on_retry(attempt + 1, retries, wait_sec, f"HTTP {code}")
                eff_sleep(wait_sec)
                continue
            raise RetrievalBackendError(f"HTTP {code} from {url}: {reason}") from exc
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
            raise RetrievalBackendError(f"Request to {url} failed: {exc}") from exc

    if len(raw) > _MAX_RESPONSE_BYTES:
        raise RetrievalBackendError(f"Response from {url} exceeded {_MAX_RESPONSE_BYTES} bytes.")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise RetrievalBackendError(f"Malformed JSON from {url}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise RetrievalBackendError(f"Expected JSON object from {url}, got {type(parsed).__name__}.")
    return parsed


def embed_texts(
    cfg: EmbeddingConfig,
    texts: list[str],
    *,
    task: str = "",
    max_retries: int = 0,
    on_retry: Callable[[int, int, float, str], None] | None = None,
    sleep_fn: Callable[[float], None] | None = None,
) -> list[list[float]]:
    """Embed texts via an OpenAI-compatible /v1/embeddings endpoint and return L2-normalized vectors."""
    if not texts:
        return []
    url = _normalize_embeddings_url(cfg.base_url)
    api_key = _resolve_api_key(cfg.api_key_env, has_forbidden_api_key=cfg.has_forbidden_api_key)
    prepared = texts if is_loopback_url(url) else [redact_secrets(t) for t in texts]

    payload: dict[str, Any] = {
        "model": cfg.model,
        "input": prepared,
    }
    if cfg.dimensions > 0:
        payload["dimensions"] = cfg.dimensions
    clean_task = (task or "").strip()
    if clean_task:
        payload["task"] = clean_task

    if max_retries > 0:
        resp = _post_json(
            url,
            payload,
            timeout_sec=cfg.timeout_sec,
            api_key=api_key,
            max_retries=max_retries,
            on_retry=on_retry,
            sleep_fn=sleep_fn,
        )
    else:
        resp = _post_json(url, payload, timeout_sec=cfg.timeout_sec, api_key=api_key)
    data = resp.get("data")
    if not isinstance(data, list) or len(data) != len(texts):
        raise RetrievalBackendError(
            f"Expected {len(texts)} embedding item(s) from {url}, got {len(data) if isinstance(data, list) else type(data).__name__}."
        )

    ordered: list[Any] = [None] * len(texts)
    if all(
        isinstance(item, dict) and not isinstance(item.get("index"), bool) and isinstance(item.get("index"), int)
        for item in data
    ):
        for item in data:
            idx = int(item["index"])
            if idx < 0 or idx >= len(texts) or ordered[idx] is not None:
                raise RetrievalBackendError(f"Invalid or duplicate embedding index {idx} from {url}.")
            ordered[idx] = item
    else:
        ordered = list(data)

    vectors: list[list[float]] = []
    expected_dim: int | None = None
    for item in ordered:
        if not isinstance(item, dict) or not isinstance(item.get("embedding"), list):
            raise RetrievalBackendError(f"Missing 'embedding' array in item from {url}.")
        raw_vec = item["embedding"]
        if any(isinstance(v, bool) or not isinstance(v, (int, float)) for v in raw_vec):
            raise RetrievalBackendError(f"Non-numeric value inside embedding vector from {url}.")
        normed = _l2_normalize([float(v) for v in raw_vec])
        if expected_dim is None:
            expected_dim = len(normed)
        elif len(normed) != expected_dim:
            raise RetrievalBackendError(f"Inconsistent embedding dimensions from {url}: {len(normed)} != {expected_dim}.")
        vectors.append(normed)
    return vectors


def rerank_documents(cfg: RerankConfig, query: str, documents: list[str]) -> list[tuple[int, float]]:
    """Call /v1/rerank endpoint (strictly 0-retry fail-fast) and return (doc_index, relevance_score) descending."""
    if not documents:
        return []
    url = _normalize_rerank_url(cfg.base_url)
    if not (cfg.model or "").strip():
        raise RetrievalBackendError("rerank model is empty.")
    api_key = _resolve_api_key(cfg.api_key_env, has_forbidden_api_key=cfg.has_forbidden_api_key)

    if is_loopback_url(url):
        safe_query = query
        safe_docs = documents
    else:
        safe_query = redact_secrets(query)
        safe_docs = [redact_secrets(d) for d in documents]

    payload: dict[str, Any] = {
        "model": cfg.model,
        "query": safe_query,
        "documents": safe_docs,
        "top_n": min(cfg.top_n, len(documents)),
    }
    resp = _post_json(url, payload, timeout_sec=cfg.timeout_sec, api_key=api_key)
    results = resp.get("results")
    if not isinstance(results, list):
        raise RetrievalBackendError(f"Missing 'results' list from rerank endpoint {url}.")

    best_by_idx: dict[int, float] = {}
    for item in results:
        if not isinstance(item, dict):
            raise RetrievalBackendError(f"Malformed rerank result item from {url}.")
        idx = item.get("index")
        score = item.get("relevance_score")
        if isinstance(idx, bool) or not isinstance(idx, int) or idx < 0 or idx >= len(documents):
            raise RetrievalBackendError(f"Invalid rerank index {idx!r} from {url}.")
        if isinstance(score, bool) or not isinstance(score, (int, float)) or not math.isfinite(float(score)):
            raise RetrievalBackendError(f"Invalid rerank relevance_score {score!r} from {url}.")
        f_score = float(score)
        if idx not in best_by_idx or f_score > best_by_idx[idx]:
            best_by_idx[idx] = f_score

    ranked = sorted(best_by_idx.items(), key=lambda pair: pair[1], reverse=True)
    return ranked
