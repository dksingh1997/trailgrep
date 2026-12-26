# Trailgrep benchmark report

Runs: B5 (2026-12-24T14:04:44Z).

## Machine

| Detail | Value |
|---|---|
| CPU | Apple M4 Pro |
| Cores | 14 |
| Memory (GB) | 48.00 |
| Operating system | Darwin 24.6.0 |
| Architecture | arm64 |
| Python | 3.9.6 |
| Benchmarks | B5 |

## Dataset

Synthetic logs from `bench.gen`: seed 1, 30.00 days, 2026-11-21T00:00:00Z to 2026-12-21T00:00:00Z, 10 attack scenario instances.

| Source type | Files | Events | Raw size | Gzip size | Gzip ratio |
|---|---|---|---|---|---|
| aws:cloudtrail | 41,760 | 9,234,035 | 14.03 GB | 1.41 GB | 0.100 |
| github:audit | 4,320 | 2,723,163 | 2.00 GB | 251.77 MB | 0.126 |
| okta:system | 8,640 | 1,879,088 | 4.01 GB | 341.48 MB | 0.085 |
| **all** | 54,720 | 13,836,286 | 20.04 GB | 2.00 GB | 0.100 |

## B5 Baselines without an index

DuckDB baseline skipped: switched off.
Seconds for one full pass over the gzip files (8 parallel). The Trailgrep column is the warm p50 of the same query from B4, when that was run.

| Query | ripgrep s | ripgrep matches | DuckDB s | DuckDB rows | Trailgrep s | Error |
|---|---|---|---|---|---|---|
| lookup-ip-cloudtrail | 13.881 | 351 | - | - | - | - |
| lookup-access-key | 8.443 | 104,968 | - | - | - | - |
| lookup-okta-user | 8.251 | 37,229 | - | - | - | - |
| lookup-github-actor | 8.600 | 41,344 | - | - | - | - |
| lookup-ip-okta | 8.554 | 37 | - | - | - | - |
| rare-new-access-key | 10.465 | 3 | - | - | - | - |
| rare-event-id | 10.975 | 1 | - | - | - | - |
| rare-okta-user-id | 14.395 | 2,732 | - | - | - | - |
| rare-github-document-id | 9.234 | 1 | - | - | - | - |
| rare-new-user-name | 8.297 | 11 | - | - | - | - |
| substring-event-name | 7.836 | 5,140 | - | - | - | - |
| substring-user-agent | 6.647 | 385,782 | - | - | - | - |
| substring-role-in-arn | 8.471 | 452,063 | - | - | - | - |
| substring-error-message | 9.932 | 731 | - | - | - | - |
| substring-okta-uri | 8.236 | 394,696 | - | - | - | - |
| timeline-attacker-ip-anywhere | 6.179 | 86 | - | - | - | - |
| timeline-employee-last-day | 6.265 | 245,000 | - | - | - | - |

Not run: B0, B1, B2, B3, B4.
