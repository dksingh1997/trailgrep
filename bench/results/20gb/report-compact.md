# Trailgrep benchmark report

Runs: B1 (2026-12-24T13:08:47Z), B2 (2026-12-24T13:08:47Z).

## Machine

| Detail | Value |
|---|---|
| CPU | Apple M4 Pro |
| Cores | 14 |
| Memory (GB) | 48.00 |
| Operating system | Darwin 24.6.0 |
| Architecture | arm64 |
| Python | 3.9.6 |
| Benchmarks | B1, B2 |

## Dataset

Synthetic logs from `bench.gen`: seed 1, 30.00 days, 2026-11-21T00:00:00Z to 2026-12-21T00:00:00Z, 10 attack scenario instances.

| Source type | Files | Events | Raw size | Gzip size | Gzip ratio |
|---|---|---|---|---|---|
| aws:cloudtrail | 41,760 | 9,234,035 | 14.03 GB | 1.41 GB | 0.100 |
| github:audit | 4,320 | 2,723,163 | 2.00 GB | 251.77 MB | 0.126 |
| okta:system | 8,640 | 1,879,088 | 4.01 GB | 341.48 MB | 0.085 |
| **all** | 54,720 | 13,836,286 | 20.04 GB | 2.00 GB | 0.100 |

## B1 Ingest speed

8 ingest worker processes. Sizes are uncompressed bytes read. CPU time is the ingest client's.

| Source type | Objects | Events | Raw size | Seconds | GB/hour | MB/s | Events/s | CPU-s/GB | Failed objects | Rejected events |
|---|---|---|---|---|---|---|---|---|---|---|
| aws:cloudtrail | 41,760 | 9,234,035 | 14.03 GB | 277.00 | 182.39 | 50.66 | 33,336.00 | 47.79 | 0 | 0 |
| okta:system | 8,640 | 1,879,088 | 4.01 GB | 85.67 | 168.47 | 46.80 | 21,933.40 | 46.18 | 0 | 0 |
| github:audit | 4,320 | 2,723,163 | 2.00 GB | 65.03 | 110.81 | 30.78 | 41,876.60 | 72.80 | 0 | 0 |
| **all** | 54,720 | 13,836,286 | 20.04 GB | 427.70 | 168.72 | 46.87 | 32,350.50 | 49.97 | 0 | 0 |

All events searchable 6.64 s after the last batch was sent.
Engine CPU: 1,589.58 s, 79.30 CPU-s/GB.

## B2 Index size

| Source type | Raw events | Index events | Raw size | Gzip size | Index size | Index / raw | Index / gzip | Index bytes per event | Splits |
|---|---|---|---|---|---|---|---|---|---|
| aws:cloudtrail | 9,234,035 | 9,234,035 | 14.03 GB | 1.41 GB | 3.83 GB | 0.273 | 2.724 | 415.0 | 24 |
| github:audit | 2,723,163 | 2,723,163 | 2.00 GB | 251.77 MB | 700.94 MB | 0.350 | 2.784 | 257.4 | 46 |
| okta:system | 1,879,088 | 1,879,088 | 4.01 GB | 341.48 MB | 806.36 MB | 0.201 | 2.361 | 429.1 | 2 |
| **all** | 13,836,286 | 13,836,286 | 20.04 GB | 2.00 GB | 5.34 GB | 0.266 | 2.670 | 385.9 | 72 |

Not run: B0, B3, B4, B5.
