# Benchmarks

`bench_warmup.py` measures deterministic engineering metrics rather than synthetic LLM-as-Judge scores.

## Reproduce Locally

```bash
python3 benchmarks/bench_warmup.py --seed 42 --scale 1000
```

## Metric Definitions

- **In-process `warmup` latency (p50 / p95)**: Time spent inside `run_warmup()` scanning the trusted `.rotless/memories/` directory, opening `index.sqlite` in read-only URI mode, applying anti-rot filters, enforcing the character budget, and wrapping snippets in nonce fences.
- **End-to-end CLI wall-clock `warmup` (p50 / p95)**: Full subprocess invocation of `python -m rotless warmup --format claude-hook`, including Python interpreter startup overhead.
- **Stale/Superseded Leakage Rate @ Top-5**: Percentage of stale (`stale_after` elapsed) or `superseded` cards surfaced in top results by unfiltered FTS5 vs `rotless warmup` (expected `0.0%`).

## Honest Limitations

- **Python startup floor**: Because `rotless` is pure Python 3.11+ with zero native extensions, end-to-end CLI invocations include ~25–55ms of Python interpreter startup overhead compared to compiled Rust/Go binaries.
- **Lexical FTS5 default**: `rotless` intentionally omits remote embeddings so zero bytes leave your machine. Exact/stemmed lexical matching and CJK bigrams work offline, while pure synonym recall without shared keywords requires explicit tags or phrasing.
