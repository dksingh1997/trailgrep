# Trailgrep benchmark report

Runs: B1 (2026-12-24T13:01:26Z), B2 (2026-12-24T13:01:26Z), B4 (2026-12-24T14:00:06Z).

## Machine

| Detail | Value |
|---|---|
| CPU | Apple M4 Pro |
| Cores | 14 |
| Memory (GB) | 48.00 |
| Operating system | Darwin 24.6.0 |
| Architecture | arm64 |
| Python | 3.9.6 |
| Benchmarks | B1, B2, B4 |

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
| aws:cloudtrail | 41,760 | 9,234,035 | 14.03 GB | 249.19 | 202.74 | 56.32 | 37,056.60 | 41.67 | 0 | 0 |
| okta:system | 8,640 | 1,879,088 | 4.01 GB | 74.90 | 192.70 | 53.53 | 25,088.20 | 40.77 | 0 | 0 |
| github:audit | 4,320 | 2,723,163 | 2.00 GB | 60.88 | 118.37 | 32.88 | 44,731.90 | 67.66 | 0 | 0 |
| **all** | 54,720 | 13,836,286 | 20.04 GB | 384.96 | 187.45 | 52.07 | 35,941.80 | 44.08 | 0 | 0 |

All events searchable 11.19 s after the last batch was sent.
Engine CPU: 1,944.09 s, 96.99 CPU-s/GB.

## B2 Index size

| Source type | Raw events | Index events | Raw size | Gzip size | Index size | Index / raw | Index / gzip | Index bytes per event | Splits |
|---|---|---|---|---|---|---|---|---|---|
| aws:cloudtrail | 9,234,035 | 9,234,035 | 14.03 GB | 1.41 GB | 8.45 GB | 0.602 | 6.007 | 915.2 | 59 |
| github:audit | 2,723,163 | 2,723,163 | 2.00 GB | 251.77 MB | 1.21 GB | 0.603 | 4.791 | 442.9 | 33 |
| okta:system | 1,879,088 | 1,879,088 | 4.01 GB | 341.48 MB | 1.54 GB | 0.384 | 4.503 | 818.3 | 5 |
| **all** | 13,836,286 | 13,836,286 | 20.04 GB | 2.00 GB | 11.19 GB | 0.558 | 5.597 | 809.1 | 97 |

## B4 Query latency

Milliseconds around `trailgrep.query.execute`. 5 executions per client thread, 2 warm-up runs, clients spread over 4 processes. Cold is the first execution of the run.

By query class (median over the class's queries; p99 is the worst query):

| Class | Parallel | Queries | Cold | p50 | p95 | p99 | Errors |
|---|---|---|---|---|---|---|---|
| count_by_field | 1 | 5 | 88.1 | 12.3 | 15.3 | 31.2 | 0 |
| count_by_field | 10 | 5 | 88.1 | 16.7 | 45.3 | 101.5 | 0 |
| count_by_field | 50 | 5 | 88.1 | 60.7 | 118.0 | 438.9 | 0 |
| count_by_field | 100 | 5 | 88.1 | 115.0 | 181.8 | 860.8 | 0 |
| entity_timeline | 1 | 5 | 101.2 | 16.8 | 19.2 | 56.5 | 0 |
| entity_timeline | 10 | 5 | 101.2 | 46.7 | 68.2 | 280.1 | 0 |
| entity_timeline | 50 | 5 | 101.2 | 235.2 | 325.1 | 1,232.4 | 0 |
| entity_timeline | 100 | 5 | 101.2 | 373.2 | 475.3 | 2,531.7 | 0 |
| lookup | 1 | 5 | 113.2 | 90.2 | 99.8 | 281.4 | 0 |
| lookup | 10 | 5 | 113.2 | 412.7 | 453.5 | 944.1 | 0 |
| lookup | 50 | 5 | 113.2 | 1,813.0 | 2,604.3 | 4,066.5 | 0 |
| lookup | 100 | 5 | 113.2 | 3,389.0 | 3,850.9 | 9,530.3 | 0 |
| rare_token | 1 | 5 | 59.3 | 8.8 | 12.3 | 72.3 | 0 |
| rare_token | 10 | 5 | 59.3 | 25.5 | 41.7 | 435.7 | 0 |
| rare_token | 50 | 5 | 59.3 | 52.6 | 90.4 | 2,264.6 | 0 |
| rare_token | 100 | 5 | 59.3 | 106.3 | 140.3 | 8,148.5 | 0 |
| substring | 1 | 5 | 473.3 | 84.6 | 90.6 | 1,851.5 | 0 |
| substring | 10 | 5 | 473.3 | 306.7 | 365.8 | 9,709.3 | 0 |
| substring | 50 | 5 | 473.3 | 1,345.6 | 1,580.1 | 46,905.0 | 0 |
| substring | 100 | 5 | 473.3 | 2,821.5 | 3,176.7 | 92,333.5 | 0 |
| time_histogram | 1 | 5 | 62.1 | 9.5 | 12.0 | 27.7 | 0 |
| time_histogram | 10 | 5 | 62.1 | 18.1 | 38.4 | 56.7 | 0 |
| time_histogram | 50 | 5 | 62.1 | 58.9 | 94.1 | 209.5 | 0 |
| time_histogram | 100 | 5 | 62.1 | 112.3 | 178.7 | 382.9 | 0 |

By query (p50 / p95 / p99 at each level of parallelism):

| Query | Cold | 1 parallel | 10 parallel | 50 parallel | 100 parallel | Pushdown | Error |
|---|---|---|---|---|---|---|---|
| lookup-ip-cloudtrail | 218.9 | 50.2 / 99.8 / 109.3 | 95.1 / 151.6 / 155.7 | 379.9 / 521.8 / 603.6 | 752.6 / 955.8 / 1,052.4 | no | - |
| lookup-access-key | 86.3 | 159.0 / 279.2 / 281.4 | 673.6 / 792.2 / 825.2 | 2,380.0 / 2,604.3 / 2,644.0 | 3,389.0 / 3,850.9 / 3,956.5 | no | - |
| lookup-okta-user | 165.5 | 90.2 / 98.7 / 99.8 | 412.7 / 453.5 / 470.0 | 1,813.0 / 2,700.5 / 2,896.0 | 6,750.0 / 7,829.0 / 7,927.4 | no | - |
| lookup-github-actor | 113.2 | 136.5 / 210.7 / 223.2 | 868.9 / 934.2 / 944.1 | 2,985.1 / 4,019.5 / 4,066.5 | 4,184.9 / 9,338.9 / 9,530.3 | no | - |
| lookup-ip-okta | 35.6 | 13.0 / 16.0 / 16.5 | 29.0 / 44.5 / 52.4 | 103.0 / 142.7 / 151.6 | 190.5 / 324.4 / 355.6 | no | - |
| rare-new-access-key | 24.4 | 6.9 / 9.8 / 10.4 | 11.5 / 27.5 / 28.0 | 34.4 / 79.1 / 85.8 | 61.1 / 111.1 / 129.1 | no | - |
| rare-event-id | 86.3 | 6.5 / 8.9 / 9.2 | 8.6 / 27.3 / 27.8 | 26.5 / 71.3 / 74.2 | 50.5 / 122.1 / 133.5 | no | - |
| rare-okta-user-id | 300.4 | 71.5 / 72.2 / 72.3 | 343.4 / 420.3 / 435.7 | 1,910.9 / 2,196.4 / 2,264.6 | 4,157.4 / 7,457.9 / 8,148.5 | no | - |
| rare-github-document-id | 46.1 | 8.8 / 12.3 / 12.4 | 25.6 / 44.0 / 46.6 | 52.6 / 90.4 / 121.5 | 106.3 / 140.5 / 154.9 | no | - |
| rare-new-user-name | 59.3 | 12.1 / 18.3 / 18.6 | 25.5 / 41.7 / 44.7 | 57.9 / 100.8 / 120.8 | 111.3 / 140.3 / 152.5 | no | - |
| substring-event-name | 671.2 | 200.2 / 323.3 / 336.8 | 1,068.9 / 1,395.6 / 1,491.7 | 5,614.1 / 6,771.3 / 7,370.5 | 5,614.1 / 7,856.7 / 8,397.5 | no | - |
| substring-user-agent | 258.4 | 65.1 / 71.5 / 72.3 | 208.6 / 273.2 / 288.0 | 1,118.7 / 1,314.4 / 1,395.7 | 2,094.3 / 2,346.5 / 2,407.0 | no | - |
| substring-role-in-arn | 473.3 | 84.6 / 90.6 / 91.1 | 306.7 / 365.8 / 378.5 | 1,345.6 / 1,580.1 / 1,606.7 | 2,821.5 / 3,176.7 / 3,296.8 | no | - |
| substring-error-message | 4,880.5 | 1,786.0 / 1,842.5 / 1,851.5 | 9,212.7 / 9,608.2 / 9,709.3 | 45,804.8 / 46,713.2 / 46,905.0 | 91,651.8 / 92,297.5 / 92,333.5 | no | - |
| substring-okta-uri | 233.5 | 75.4 / 78.4 / 78.9 | 180.9 / 245.3 / 254.7 | 873.0 / 1,091.5 / 1,143.0 | 1,716.1 / 2,149.2 / 2,324.8 | no | - |
| count-by-event-name | 89.2 | 15.0 / 18.8 / 19.2 | 26.5 / 48.8 / 51.5 | 95.7 / 138.2 / 147.9 | 182.9 / 253.9 / 279.6 | yes | - |
| count-errors-by-code | 124.1 | 10.1 / 12.5 / 12.9 | 13.9 / 36.3 / 36.8 | 49.5 / 90.5 / 96.4 | 107.1 / 172.5 / 189.1 | yes | - |
| count-okta-failures-by-user | 71.4 | 29.0 / 31.1 / 31.2 | 64.9 / 94.0 / 101.5 | 266.4 / 373.2 / 438.9 | 536.2 / 752.6 / 860.8 | yes | - |
| count-clones-by-actor | 66.9 | 12.3 / 15.3 / 15.8 | 16.7 / 42.8 / 43.7 | 60.7 / 118.0 / 123.5 | 115.0 / 181.8 / 209.1 | yes | - |
| count-top-services-in-account | 88.1 | 8.6 / 11.1 / 11.5 | 14.6 / 45.3 / 45.5 | 53.8 / 92.3 / 100.6 | 106.9 / 171.4 / 177.9 | yes | - |
| histogram-all-by-type | 82.2 | 15.7 / 26.7 / 27.7 | 28.7 / 47.0 / 53.3 | 105.7 / 155.5 / 166.6 | 199.2 / 297.2 / 326.1 | yes | - |
| histogram-access-denied | 62.1 | 9.5 / 12.0 / 12.3 | 18.1 / 38.4 / 39.3 | 58.9 / 94.1 / 102.9 | 112.3 / 178.7 / 207.3 | yes | - |
| histogram-okta-sign-ins | 42.0 | 8.1 / 11.8 / 12.4 | 12.5 / 33.5 / 34.4 | 49.9 / 89.1 / 95.6 | 86.7 / 149.4 / 159.6 | yes | - |
| histogram-git-by-action | 101.4 | 22.7 / 25.6 / 25.6 | 35.7 / 52.7 / 56.7 | 123.9 / 177.4 / 209.5 | 258.4 / 353.7 / 382.9 | yes | - |
| histogram-stolen-key-by-ip | 54.6 | 8.5 / 10.6 / 11.0 | 14.6 / 21.4 / 26.7 | 52.8 / 92.1 / 102.0 | 92.6 / 168.1 / 184.0 | yes | - |
| timeline-user-across-sources | 77.6 | 16.8 / 19.2 / 19.4 | 46.7 / 68.2 / 72.2 | 235.2 / 325.1 / 343.8 | 373.2 / 475.3 / 498.0 | no | - |
| timeline-attacker-ip-anywhere | 70.6 | 10.3 / 12.7 / 13.1 | 24.2 / 41.1 / 43.7 | 100.2 / 134.2 / 146.0 | 194.3 / 259.4 / 284.4 | no | - |
| timeline-employee-last-day | 117.9 | 52.2 / 55.9 / 56.5 | 214.9 / 268.5 / 280.1 | 1,027.0 / 1,203.6 / 1,232.4 | 2,139.6 / 2,463.2 / 2,531.7 | no | - |
| timeline-github-user | 101.2 | 16.0 / 17.9 / 18.2 | 32.9 / 53.8 / 57.2 | 153.6 / 209.2 / 217.6 | 315.3 / 413.4 / 444.0 | no | - |
| timeline-attacker-network | 181.4 | 40.9 / 46.7 / 47.2 | 123.0 / 184.4 / 212.4 | 503.9 / 596.7 / 637.7 | 984.9 / 1,268.8 / 1,384.7 | no | - |

Not run: B0, B3, B5.
