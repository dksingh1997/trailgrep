# Benchmarks on 20 GB of generated logs

One run on 24 December 2026 on a laptop (Apple M4 Pro, 14 cores, 48 GB memory, local SSD) with a
single Quickwit 0.9.3 node and 8 ingest worker processes. Other work ran on the same machine and
the same engine node during the run, so read the speeds as a floor and the engine CPU as a ceiling.
Nothing here was measured on cloud hardware.

Data: 13,836,286 events in 54,720 files, 20.04 GB uncompressed (CloudTrail 14.03 GB, Okta System Log 4.01 GB, GitHub
audit log 2.00 GB), written by `bench.gen` with seed 1. The raw result files are in [`20gb/`](20gb/), with
one generated report per label: [lean](20gb/report-lean.md), [full](20gb/report-full.md),
[compact](20gb/report-compact.md), [freshness](20gb/report-fresh.md), [baselines](20gb/report-base.md).

## Ingest and index size

| Measure | `full` | `lean` | `compact` |
|---|---|---|---|
| Ingest speed | 52.1 MB/s, 187 GB an hour | 57.3 MB/s, 206 GB an hour | 46.9 MB/s, 169 GB an hour |
| Events a second | 35,941 | 39,528 | 32,350 |
| CPU seconds per GB, ingest workers | 44.1 | 46.2 | 50.0 |
| CPU seconds per GB, engine | 97.0 | 67.5 | 79.3 |
| Index size, share of raw | 55.9% | 35.9% | 26.6% |
| Index size, times the gzip size | 5.60 | 3.60 | 2.67 |
| Searchable after the last batch | 11.2 s | 10.2 s | 6.6 s |
| Failed files, rejected events | 0, 0 | 0, 0 | 0, 0 |
| Events in the index equal events in the files | yes | yes | yes |

## Correctness (`lean`)

30 of 30 queries return the count that a brute-force scan of every raw file returns (13,836,286 events in 54,720
files, 258 s). The first page of every query that returns events was checked too: all full and right.

## Freshness

A new file of 200 events is searchable 10.8 s after it is written (median of 10 rounds; 95th percentile
12.6 s, slowest 14.1 s) with the engine's commit timeout at 10 s. The wait is the commit; the ingest call
takes 15 ms.

## Query latency

Milliseconds for one query at a time (5 runs after 2 warm-up runs); each cell is the median over the 5
queries of the class.

| Class | `lean` median | `lean` 95th percentile | `full` median | `full` 95th percentile |
|---|---|---|---|---|
| Look up one value of a field | 60 | 63 | 90 | 100 |
| Find a rare token anywhere | 9 | 21 | 9 | 12 |
| Substring of one field | 91 | 103 | 85 | 91 |
| Count by a field | 14 | 24 | 12 | 15 |
| Histogram over time | 13 | 27 | 9 | 12 |
| Timeline of one entity across sources | 20 | 38 | 17 | 19 |

With 10 queries at once the `lean` medians are: look up one value of a field 311 ms; find a rare token anywhere 10 ms; substring of one field 315 ms; count by a field 15 ms; histogram over time 14 ms; timeline of one entity across sources 45 ms.

One substring query stands out on `lean`: `errorMessage=*svc-snowflake-loader*` takes 1.9 s at the median. The
words of the pattern also occur in other fields of 178,396 events, and each of those is then checked row by
row; its count takes about 13 s. The `full` profile indexes the words of each field. The first run of a
substring query after a start takes about 2.4 s on `lean`.

## Without an index

The same 17 searches as plain text with ripgrep over the gzip files (8 at a time) take 6.2 to 14.4 s each,
8.5 s at the median. DuckDB was not run.

## What this run does not show

- Cloud hardware, object storage latency, or more than one engine node.
- Data larger than memory: 20 GB of raw logs gives a 7.2 GB `lean` index, which the page cache holds.
- A comparison with another product.
