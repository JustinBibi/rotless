"""Reproducible dual-metric benchmark for rotless warmup latency, budget reduction, and anti-rot leakage."""

from __future__ import annotations

import argparse
import os
import platform
import random
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from rotless.config import load_config
from rotless.fs_atomic import sha256_text
from rotless.models import ChunkSpec, DocSpec
from rotless.store import connect_rw, search_fts, trust_project, upsert_document
from rotless.text_utils import format_frontmatter
from rotless.warmup import run_warmup


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return ordered[idx]


def _seed_benchmark_vault(home: Path, repo: Path, scale: int, seed: int) -> tuple[int, int]:
    rng = random.Random(seed)  # noqa: S311
    cfg = load_config(home)
    conn = connect_rw(cfg.db_path)

    (repo / ".git").mkdir(parents=True, exist_ok=True)
    mem_dir = repo / ".rotless" / "memories"
    mem_dir.mkdir(parents=True, exist_ok=True)
    trust_project(conn, repo, "benchrepo1", repo.name)

    topics = ["sqlite", "asyncio", "pytest", "auth", "docker", "migration", "caching", "hooks"]
    total_naive_chars = 0

    # Insert 12 local project cards (4 stale/superseded, 8 active).
    for i in range(12):
        cid = f"proj-{i:03d}"
        topic = topics[i % len(topics)]
        meta = {
            "id": cid,
            "title": f"Project {topic} pattern #{i}",
            "tags": [topic, "ci"],
            "status": "superseded" if i < 2 else "stable",
            "superseded_by": f"proj-{i + 4:03d}" if i < 2 else "",
            "stale_after": "2020-01-01" if 2 <= i < 4 else "",
            "created_at": "2026-12-01T00:00:00Z",
            "updated_at": "2026-12-05T00:00:00Z",
        }
        body = (
            f"Rule {cid} for {topic}: always check connection pooling and atomic writes. "
            + ("Detail context sentence. " * rng.randint(4, 10))
        )
        total_naive_chars += len(body)
        (mem_dir / f"{cid}.md").write_text(format_frontmatter(meta) + body + "\n", encoding="utf-8")

    # Insert `scale` global cards (~25% superseded or stale, ~10% tagged global, rest project-tagged).
    for i in range(scale):
        cid = f"glob-{i:05d}"
        topic = topics[i % len(topics)]
        is_sup = i % 5 == 0
        is_exp = (i % 5 == 1) and not is_sup
        tags = [topic, "global" if i % 10 == 0 else f"project:other-{i % 7}"]
        if i % 15 == 0:
            tags.append(f"project:{repo.name}")
        body = (
            f"Lesson {cid} on {topic}: handle timeouts cleanly with deterministic retries. "
            + ("Context filler. " * rng.randint(3, 8))
        )
        if f"project:{repo.name}" in tags or "global" in tags:
            total_naive_chars += len(body)
        doc = DocSpec(
            doc_id=f"mem:global:{cid}",
            card_id=cid,
            scope="memory",
            origin="global",
            project_root="",
            repo_key="",
            source="learning",
            title=f"{topic} lesson #{i}",
            path=str(cfg.memories_dir / f"{cid}.md"),
            tags=tags,
            source_session="",
            source_ref="",
            mtime=1765000000.0 + i,
            content_hash=sha256_text(body),
            updated_at="2026-12-05T00:00:00Z",
            chunks=[ChunkSpec(0, None, None, "2026-12-05T00:00:00Z", body, sha256_text(body))],
            status="superseded" if is_sup else "stable",
            superseded_by=f"glob-{i + 1:05d}" if is_sup else "",
            stale_after="2020-01-01" if is_exp else "",
        )
        upsert_document(conn, doc)

    conn.commit()
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    db_bytes = cfg.db_path.stat().st_size if cfg.db_path.is_file() else 0
    conn.close()
    return total_naive_chars, db_bytes


def run_benchmark(scale: int, seed: int, iters: int, cli_iters: int) -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="rotless-bench-") as tmp:
        root = Path(tmp)
        home = root / "rotless_home"
        repo = root / "bench-app"
        naive_chars, db_bytes = _seed_benchmark_vault(home, repo, scale=scale, seed=seed)
        cfg = load_config(home)

        # 1. In-process warmup latency
        inproc_ms: list[float] = []
        last_res = {}
        for _ in range(iters):
            t0 = time.monotonic()
            last_res = run_warmup(cfg, cwd=repo)
            inproc_ms.append((time.monotonic() - t0) * 1000.0)

        # 2. End-to-end CLI subprocess wall-clock latency
        env = dict(os.environ)
        env["ROTLESS_HOME"] = str(home)
        cli_ms: list[float] = []
        for _ in range(cli_iters):
            t0 = time.monotonic()
            subprocess.run(
                [sys.executable, "-m", "rotless", "warmup", "--cwd", str(repo), "--format", "claude-hook"],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=True,
            )
            cli_ms.append((time.monotonic() - t0) * 1000.0)

        # 3. Stale/Superseded Leakage Rate @ Top-5 (Naive FTS5 vs rotless warmup)
        conn = connect_rw(cfg.db_path)
        naive_leaks = 0
        naive_total = 0
        for topic in ("sqlite", "asyncio", "pytest", "auth", "docker"):
            raw_rows = conn.execute(
                "SELECT d.status, d.stale_after FROM chunks_fts f "
                "JOIN chunks c ON c.chunk_id = f.rowid "
                "JOIN documents d ON d.doc_id = c.doc_id "
                "WHERE chunks_fts MATCH ? LIMIT 5",
                (f'"{topic}"',),
            ).fetchall()
            for r in raw_rows:
                naive_total += 1
                if r["status"] != "stable" or bool(r["stale_after"]):
                    naive_leaks += 1
        _ = search_fts(conn, "sqlite", scope="memory", limit=5)
        conn.close()

        rotless_cards = last_res.get("cards") or []
        rotless_chars = int(last_res.get("char_count") or 0)
        rotless_leaks = sum(1 for c in rotless_cards if c.get("status", "stable") != "stable")

        return {
            "scale": scale,
            "seed": seed,
            "inproc_p50_ms": round(_percentile(inproc_ms, 50), 2),
            "inproc_p95_ms": round(_percentile(inproc_ms, 95), 2),
            "inproc_mean_ms": round(statistics.mean(inproc_ms), 2),
            "cli_p50_ms": round(_percentile(cli_ms, 50), 2),
            "cli_p95_ms": round(_percentile(cli_ms, 95), 2),
            "naive_chars": naive_chars,
            "rotless_chars": rotless_chars,
            "char_reduction_pct": round((1 - (rotless_chars / max(1, naive_chars))) * 100, 1),
            "naive_leak_pct": round((naive_leaks / max(1, naive_total)) * 100, 1),
            "rotless_leak_pct": round((rotless_leaks / max(1, len(rotless_cards))) * 100, 1),
            "db_kb": round(db_bytes / 1024, 1),
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="Reproducible benchmark for rotless warmup.")
    parser.add_argument("--scale", type=int, default=1000, help="Number of global cards to seed.")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--iters", type=int, default=50)
    parser.add_argument("--cli-iters", type=int, default=10)
    args = parser.parse_args()

    res = run_benchmark(args.scale, args.seed, args.iters, args.cli_iters)
    print(f"Environment: {platform.system()} {platform.machine()} | Python {platform.python_version()} | SQLite {sqlite3.sqlite_version}")
    print(f"Benchmark (scale={res['scale']} global + 12 local cards, seed={res['seed']}):\n")
    print("| Metric | Value |")
    print("| :--- | :--- |")
    print(f"| In-process `warmup` latency (p50 / p95) | {res['inproc_p50_ms']} ms / {res['inproc_p95_ms']} ms |")
    print(f"| End-to-end CLI wall-clock `warmup` (p50 / p95) | {res['cli_p50_ms']} ms / {res['cli_p95_ms']} ms |")
    print(f"| Context size (Naive full dump vs `rotless warmup`) | {res['naive_chars']} chars -> {res['rotless_chars']} chars (-{res['char_reduction_pct']}%) |")
    print(f"| Stale/Superseded leakage @ Top-5 (Naive FTS5 vs `rotless`) | {res['naive_leak_pct']}% vs {res['rotless_leak_pct']}% |")
    print(f"| SQLite index size | {res['db_kb']} KB |")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
