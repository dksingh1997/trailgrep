# Trailgrep benchmark report

Runs: B3 (2026-12-24T14:02:09Z).

## Machine

| Detail | Value |
|---|---|
| CPU | Apple M4 Pro |
| Cores | 14 |
| Memory (GB) | 48.00 |
| Operating system | Darwin 24.6.0 |
| Architecture | arm64 |
| Python | 3.9.6 |
| Benchmarks | B3 |

## B3 Freshness: file written to searchable

10 rounds of one file with 200 events; commit timeout 10 s; 10 found, 0 timed out. Seconds.

| Measure | p50 | p95 | p99 | max |
|---|---|---|---|---|
| File written to searchable | 10.766 | 12.616 | 13.775 | 14.065 |
| Ingest call | 0.015 | 0.033 | 0.040 | 0.042 |
| Wait for commit | 10.752 | 12.588 | 13.737 | 14.024 |

Not run: B0, B1, B2, B4, B5.
