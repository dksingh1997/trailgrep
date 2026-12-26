"""The benchmark harness. Each module is runnable and writes one JSON file per run
under `bench/reports/raw/`; `python3 -m bench.report` turns those into a Markdown report.

Run from the repository root, against a folder written by `python3 -m bench.gen` and a
running search engine:

    python3 -m bench.harness.b1_ingest      --data DIR --workers 8 --recreate   # ingest speed
    python3 -m bench.harness.b2_index_size  --data DIR                          # index size
    python3 -m bench.harness.b0_correctness --data DIR --workers 8              # engine counts against brute force
    python3 -m bench.harness.b4_latency     --data DIR                          # query latency
    python3 -m bench.harness.b3_freshness                                       # file written -> searchable
    python3 -m bench.harness.b5_baselines   --data DIR --jobs 8                 # ripgrep and DuckDB (no engine)

B1 must run before B0, B2 and B4, which read what it ingested. `trailgrep_api` holds every
call into the other Trailgrep packages.
"""

from __future__ import annotations

BENCHMARKS = (
    "b0_correctness",
    "b1_ingest",
    "b2_index_size",
    "b3_freshness",
    "b4_latency",
    "b5_baselines",
)
