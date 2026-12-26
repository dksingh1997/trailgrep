# Trailgrep benchmark report

Runs: B0 (2026-12-24T15:02:47Z), B1 (2026-12-24T12:54:45Z), B2 (2026-12-24T12:54:46Z), B4 (2026-12-24T14:56:55Z).

## Machine

| Detail | Value |
|---|---|
| CPU | Apple M4 Pro |
| Cores | 14 |
| Memory (GB) | 48.00 |
| Operating system | Darwin 24.6.0 |
| Architecture | arm64 |
| Python | 3.9.6 |
| Benchmarks | B0, B1, B2, B4 |

## Dataset

Synthetic logs from `bench.gen`: seed 1, 30.00 days, 2026-11-21T00:00:00Z to 2026-12-21T00:00:00Z, 10 attack scenario instances.

| Source type | Files | Events | Raw size | Gzip size | Gzip ratio |
|---|---|---|---|---|---|
| aws:cloudtrail | 41,760 | 9,234,035 | 14.03 GB | 1.41 GB | 0.100 |
| github:audit | 4,320 | 2,723,163 | 2.00 GB | 251.77 MB | 0.126 |
| okta:system | 8,640 | 1,879,088 | 4.01 GB | 341.48 MB | 0.085 |
| **all** | 54,720 | 13,836,286 | 20.04 GB | 2.00 GB | 0.100 |

## B0 Correctness: engine count against brute force

30 of 30 compared queries return the brute-force count; 13836286 events in 54720 files were scanned in 257.74 s.

| Query | Class | Brute force | Engine | Match | Exact | Pushdown | Page ok | Error |
|---|---|---|---|---|---|---|---|---|
| lookup-ip-cloudtrail | lookup | 351 | 351 | yes | yes | yes | yes | - |
| lookup-access-key | lookup | 104,968 | 104,968 | yes | yes | yes | yes | - |
| lookup-okta-user | lookup | 19,801 | 19,801 | yes | yes | yes | yes | - |
| lookup-github-actor | lookup | 41,344 | 41,344 | yes | yes | yes | yes | - |
| lookup-ip-okta | lookup | 37 | 37 | yes | yes | yes | yes | - |
| rare-new-access-key | rare_token | 3 | 3 | yes | yes | yes | yes | - |
| rare-event-id | rare_token | 1 | 1 | yes | yes | yes | yes | - |
| rare-okta-user-id | rare_token | 2,491 | 2,491 | yes | yes | yes | yes | - |
| rare-github-document-id | rare_token | 1 | 1 | yes | yes | yes | yes | - |
| rare-new-user-name | rare_token | 5 | 5 | yes | yes | yes | yes | - |
| substring-event-name | substring | 5,044 | 5,044 | yes | yes | yes | yes | - |
| substring-user-agent | substring | 385,782 | 385,782 | yes | no | no | yes | - |
| substring-role-in-arn | substring | 446,388 | 446,388 | yes | no | no | yes | - |
| substring-error-message | substring | 737 | 737 | yes | no | no | yes | - |
| substring-okta-uri | substring | 394,696 | 394,696 | yes | yes | yes | yes | - |
| count-by-event-name | count_by_field | 9,234,035 | 9,234,035 | yes | yes | yes | - | - |
| count-errors-by-code | count_by_field | 296,876 | 296,876 | yes | yes | yes | - | - |
| count-okta-failures-by-user | count_by_field | 18,083 | 18,083 | yes | yes | yes | - | - |
| count-clones-by-actor | count_by_field | 557,225 | 557,225 | yes | yes | yes | - | - |
| count-top-services-in-account | count_by_field | 4,043,220 | 4,043,220 | yes | yes | yes | - | - |
| histogram-all-by-type | time_histogram | 13,836,286 | 13,836,286 | yes | yes | yes | - | - |
| histogram-access-denied | time_histogram | 70,642 | 70,642 | yes | yes | yes | - | - |
| histogram-okta-sign-ins | time_histogram | 102,219 | 102,219 | yes | yes | yes | - | - |
| histogram-git-by-action | time_histogram | 1,871,105 | 1,871,105 | yes | yes | yes | - | - |
| histogram-stolen-key-by-ip | time_histogram | 371 | 371 | yes | yes | yes | - | - |
| timeline-user-across-sources | entity_timeline | 91 | 91 | yes | yes | yes | yes | - |
| timeline-attacker-ip-anywhere | entity_timeline | 49 | 49 | yes | yes | yes | yes | - |
| timeline-employee-last-day | entity_timeline | 564 | 564 | yes | yes | yes | - | - |
| timeline-github-user | entity_timeline | 127 | 127 | yes | yes | yes | - | - |
| timeline-attacker-network | entity_timeline | 592 | 592 | yes | yes | yes | - | - |

## B1 Ingest speed

8 ingest worker processes. Sizes are uncompressed bytes read. CPU time is the ingest client's.

| Source type | Objects | Events | Raw size | Seconds | GB/hour | MB/s | Events/s | CPU-s/GB | Failed objects | Rejected events |
|---|---|---|---|---|---|---|---|---|---|---|
| aws:cloudtrail | 41,760 | 9,234,035 | 14.03 GB | 234.18 | 215.73 | 59.93 | 39,431.10 | 45.33 | 0 | 0 |
| okta:system | 8,640 | 1,879,088 | 4.01 GB | 66.36 | 217.50 | 60.42 | 28,316.10 | 42.53 | 0 | 0 |
| github:audit | 4,320 | 2,723,163 | 2.00 GB | 49.49 | 145.59 | 40.44 | 55,019.30 | 59.35 | 0 | 0 |
| **all** | 54,720 | 13,836,286 | 20.04 GB | 350.04 | 206.15 | 57.26 | 39,528.00 | 46.17 | 0 | 0 |

All events searchable 10.23 s after the last batch was sent.
Engine CPU: 1,353.23 s, 67.51 CPU-s/GB.

## B2 Index size

| Source type | Raw events | Index events | Raw size | Gzip size | Index size | Index / raw | Index / gzip | Index bytes per event | Splits |
|---|---|---|---|---|---|---|---|---|---|
| aws:cloudtrail | 9,234,035 | 9,234,035 | 14.03 GB | 1.41 GB | 5.31 GB | 0.379 | 3.777 | 575.5 | 24 |
| github:audit | 2,723,163 | 2,723,163 | 2.00 GB | 251.77 MB | 845.72 MB | 0.422 | 3.359 | 310.6 | 19 |
| okta:system | 1,879,088 | 1,879,088 | 4.01 GB | 341.48 MB | 1.04 GB | 0.259 | 3.042 | 552.8 | 8 |
| **all** | 13,836,286 | 13,836,286 | 20.04 GB | 2.00 GB | 7.20 GB | 0.359 | 3.599 | 520.3 | 51 |

## B4 Query latency

Milliseconds around `trailgrep.query.execute`. 5 executions per client thread, 2 warm-up runs, clients spread over 4 processes. Cold is the first execution of the run.

By query class (median over the class's queries; p99 is the worst query):

| Class | Parallel | Queries | Cold | p50 | p95 | p99 | Errors |
|---|---|---|---|---|---|---|---|
| count_by_field | 1 | 5 | 30.1 | 14.2 | 24.0 | 58.2 | 0 |
| count_by_field | 10 | 5 | 30.1 | 14.6 | 47.8 | 112.1 | 0 |
| count_by_field | 50 | 5 | 30.1 | 53.2 | 102.3 | 393.8 | 0 |
| count_by_field | 100 | 5 | 30.1 | 98.7 | 184.8 | 794.1 | 0 |
| entity_timeline | 1 | 5 | 27.2 | 19.6 | 37.8 | 80.8 | 0 |
| entity_timeline | 10 | 5 | 27.2 | 44.6 | 88.8 | 298.6 | 0 |
| entity_timeline | 50 | 5 | 27.2 | 185.6 | 231.6 | 1,202.3 | 0 |
| entity_timeline | 100 | 5 | 27.2 | 358.0 | 437.3 | 2,386.2 | 0 |
| lookup | 1 | 5 | 71.5 | 59.9 | 62.6 | 122.6 | 0 |
| lookup | 10 | 5 | 71.5 | 311.0 | 357.1 | 469.5 | 0 |
| lookup | 50 | 5 | 71.5 | 1,436.5 | 1,673.7 | 2,047.3 | 0 |
| lookup | 100 | 5 | 71.5 | 2,845.9 | 3,127.4 | 4,000.6 | 0 |
| rare_token | 1 | 5 | 9.4 | 8.6 | 21.1 | 104.4 | 0 |
| rare_token | 10 | 5 | 9.4 | 9.8 | 39.2 | 437.5 | 0 |
| rare_token | 50 | 5 | 9.4 | 23.1 | 74.2 | 2,031.2 | 0 |
| rare_token | 100 | 5 | 9.4 | 47.7 | 105.5 | 4,137.9 | 0 |
| substring | 1 | 5 | 2,434.9 | 91.3 | 103.2 | 1,888.5 | 0 |
| substring | 10 | 5 | 2,434.9 | 314.5 | 376.3 | 9,757.8 | 0 |
| substring | 50 | 5 | 2,434.9 | 1,507.3 | 1,637.6 | 45,266.8 | 0 |
| substring | 100 | 5 | 2,434.9 | 3,112.9 | 3,549.7 | 88,001.6 | 0 |
| time_histogram | 1 | 5 | 22.7 | 12.9 | 26.6 | 70.8 | 0 |
| time_histogram | 10 | 5 | 22.7 | 14.2 | 50.5 | 71.5 | 0 |
| time_histogram | 50 | 5 | 22.7 | 49.4 | 91.8 | 177.5 | 0 |
| time_histogram | 100 | 5 | 22.7 | 99.8 | 165.5 | 337.6 | 0 |

By query (p50 / p95 / p99 at each level of parallelism):

| Query | Cold | 1 parallel | 10 parallel | 50 parallel | 100 parallel | Pushdown | Error |
|---|---|---|---|---|---|---|---|
| lookup-ip-cloudtrail | 99.5 | 21.4 / 60.0 / 67.1 | 41.2 / 120.4 / 127.8 | 172.4 / 243.6 / 259.6 | 343.7 / 456.0 / 509.2 | no | - |
| lookup-access-key | 70.1 | 59.9 / 62.6 / 62.7 | 311.0 / 357.1 / 367.5 | 1,436.5 / 1,673.7 / 1,711.4 | 2,845.9 / 3,127.4 / 3,186.2 | no | - |
| lookup-okta-user | 86.4 | 82.0 / 116.4 / 122.6 | 336.8 / 429.9 / 448.1 | 1,516.9 / 1,762.8 / 1,806.9 | 2,931.5 / 3,425.5 / 3,572.5 | no | - |
| lookup-github-actor | 71.5 | 69.5 / 93.5 / 98.3 | 395.8 / 461.4 / 469.5 | 1,906.8 / 2,011.8 / 2,047.3 | 3,813.6 / 3,937.6 / 4,000.6 | no | - |
| lookup-ip-okta | 18.5 | 10.4 / 13.0 / 13.4 | 23.9 / 35.5 / 37.6 | 70.7 / 261.5 / 473.2 | 129.1 / 491.9 / 540.8 | no | - |
| rare-new-access-key | 6.1 | 5.6 / 11.7 / 12.9 | 9.8 / 39.2 / 40.6 | 23.1 / 74.2 / 78.5 | 46.3 / 105.5 / 111.8 | no | - |
| rare-event-id | 9.4 | 4.8 / 11.7 / 13.0 | 12.4 / 30.2 / 30.9 | 23.1 / 64.1 / 68.3 | 47.7 / 102.4 / 108.1 | no | - |
| rare-okta-user-id | 71.1 | 76.6 / 100.1 / 104.4 | 348.0 / 424.9 / 437.5 | 1,643.7 / 1,969.2 / 2,031.2 | 3,455.9 / 4,035.8 / 4,137.9 | no | - |
| rare-github-document-id | 7.3 | 10.6 / 25.5 / 25.6 | 7.9 / 44.1 / 44.6 | 22.8 / 65.1 / 67.6 | 46.6 / 98.3 / 102.6 | no | - |
| rare-new-user-name | 9.5 | 8.6 / 21.1 / 23.3 | 7.9 / 39.0 / 39.6 | 24.5 / 75.0 / 80.4 | 49.8 / 110.9 / 124.2 | no | - |
| substring-event-name | 2,434.9 | 91.3 / 113.0 / 116.5 | 543.3 / 636.6 / 642.5 | 2,333.0 / 2,987.3 / 3,037.2 | 4,703.5 / 7,563.2 / 7,752.8 | no | - |
| substring-user-agent | 2,412.8 | 71.4 / 103.2 / 109.5 | 254.2 / 338.8 / 344.4 | 1,151.7 / 1,345.4 / 1,379.1 | 2,539.8 / 2,749.8 / 2,874.4 | no | - |
| substring-role-in-arn | 2,458.0 | 94.1 / 98.4 / 99.2 | 314.5 / 376.3 / 390.6 | 1,507.3 / 1,637.6 / 1,711.5 | 3,112.9 / 3,549.7 / 3,711.4 | no | - |
| substring-error-message | 4,215.8 | 1,871.1 / 1,886.9 / 1,888.5 | 8,966.5 / 9,505.4 / 9,757.8 | 44,095.7 / 45,162.9 / 45,266.8 | 86,923.4 / 87,961.0 / 88,001.6 | no | - |
| substring-okta-uri | 97.6 | 72.7 / 81.6 / 83.2 | 157.3 / 253.7 / 263.3 | 739.9 / 1,022.8 / 1,068.9 | 1,523.2 / 1,789.9 / 1,876.7 | no | - |
| count-by-event-name | 19.4 | 14.4 / 18.9 / 19.7 | 24.2 / 40.5 / 44.6 | 92.3 / 132.7 / 145.7 | 167.3 / 240.4 / 272.4 | yes | - |
| count-errors-by-code | 43.5 | 9.4 / 15.1 / 16.1 | 13.0 / 41.3 / 41.6 | 48.1 / 92.6 / 99.1 | 94.0 / 163.3 / 180.8 | yes | - |
| count-okta-failures-by-user | 30.1 | 30.4 / 54.4 / 58.2 | 66.0 / 100.5 / 112.1 | 251.4 / 342.9 / 393.8 | 505.7 / 705.1 / 794.1 | yes | - |
| count-clones-by-actor | 35.0 | 14.2 / 31.8 / 34.5 | 14.6 / 47.8 / 48.7 | 53.2 / 102.3 / 111.1 | 98.7 / 184.8 / 212.6 | yes | - |
| count-top-services-in-account | 25.7 | 12.1 / 24.0 / 26.4 | 11.9 / 48.7 / 49.2 | 43.4 / 90.6 / 94.9 | 87.4 / 147.0 / 153.5 | yes | - |
| histogram-all-by-type | 37.2 | 19.4 / 62.4 / 70.8 | 25.6 / 65.2 / 69.0 | 94.3 / 138.3 / 152.3 | 181.9 / 270.7 / 295.6 | yes | - |
| histogram-access-denied | 12.7 | 12.9 / 26.6 / 28.9 | 14.2 / 46.4 / 48.5 | 49.4 / 91.8 / 99.5 | 99.8 / 164.7 / 181.0 | yes | - |
| histogram-okta-sign-ins | 22.7 | 10.1 / 26.6 / 28.9 | 11.6 / 50.2 / 51.3 | 39.7 / 91.3 / 94.2 | 70.8 / 136.1 / 150.5 | yes | - |
| histogram-git-by-action | 32.0 | 24.3 / 35.2 / 37.3 | 33.2 / 68.9 / 71.5 | 120.0 / 166.2 / 177.5 | 231.6 / 311.6 / 337.6 | yes | - |
| histogram-stolen-key-by-ip | 14.3 | 11.4 / 23.0 / 24.6 | 11.2 / 50.5 / 50.7 | 43.7 / 86.8 / 91.2 | 83.8 / 165.5 / 171.5 | yes | - |
| timeline-user-across-sources | 27.2 | 19.6 / 37.8 / 40.8 | 44.6 / 88.8 / 91.6 | 185.6 / 231.6 / 247.1 | 358.0 / 437.3 / 461.6 | no | - |
| timeline-attacker-ip-anywhere | 16.6 | 13.7 / 27.8 / 30.3 | 25.8 / 64.0 / 66.1 | 102.9 / 149.1 / 157.1 | 262.2 / 353.4 / 377.8 | no | - |
| timeline-employee-last-day | 55.9 | 49.2 / 75.5 / 80.8 | 215.7 / 288.0 / 298.6 | 1,019.0 / 1,172.8 / 1,202.3 | 1,993.6 / 2,319.7 / 2,386.2 | no | - |
| timeline-github-user | 21.4 | 17.8 / 35.0 / 38.2 | 23.8 / 61.9 / 65.8 | 84.0 / 113.4 / 133.5 | 168.4 / 227.2 / 240.3 | no | - |
| timeline-attacker-network | 57.1 | 42.0 / 68.1 / 72.4 | 117.2 / 181.8 / 191.5 | 433.3 / 570.1 / 623.2 | 873.6 / 1,144.0 / 1,365.3 | no | - |

Not run: B3, B5.
