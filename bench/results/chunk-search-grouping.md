# Chunk engine: searches after the reader groups rows by value

Measured on 27 December 2026. The figures are in `chunk-search-grouping.json`.

## What changed

A search of the built-in engine checks a filter against one chunk at a time. Before, the
Python search asked the Rust reader for the values of a field row by row and ran the
filter once for every different value it met; the times of the rows came back as text and
were parsed in Python. Now:

- The reader groups the rows of a chunk by the values of the fields a filter reads
  (`keys`): one number per row, and the different values once. The search runs the filter
  once per different value and no longer walks the rows. A count by field (`stats ... by`)
  uses the same call.
- The reader returns the times of a chunk as numbers (`times`) when every row has one
  timestamp in the usual form; any other chunk is read as before.
- Opening a chunk no longer builds the shape of every table of rows. A shape is built
  when the first row of its table is read.
- The rows a chunk keeps whole (rows whose shape is rare) are checked and read in one pass
  where there were two.
- A filter on a field that differs in nearly every row (a request id, an event id) is
  answered through the words of the filter: the rows that hold the word are found first
  and only those are checked. Grouping 8,000 rows into 8,000 groups gains nothing.
  `TRAILGREP_CHUNK_GROUP_VALUES` (2048) is the number of different values in a chunk
  above which a filter is answered that way.

The answers are the same. The Python reader, and a library built before this change, are
used as before: the search asks for the two calls only when the library has them.

## How it was measured

macOS arm64 (Apple M4 Pro), Python 3.9.6, the native reader, one process with no scan
workers and no concurrent callers. 172,989 generated events (250.8 MB raw: 115,517
CloudTrail, 23,478 Okta, 33,994 GitHub; `--gb .25`, default seed) in 22 chunks of 8,000
events. Each figure is the warm p50 in milliseconds over 15 runs of a query. Nothing else
ran on the machine. Every answer was fingerprinted and compared with the answer of the
code before the change; a run stops when one differs. All runs gave the same
fingerprints.

## Before and after, same index

The index written with `TRAILGREP_CHUNK_DEFLATE_WITHIN=5`, the default when this was
measured. It shows what the code change does by itself.

| Query | Before | After | Change |
|---|---:|---:|---:|
| `_id` lookup | 21.3 | 18.4 | -14% |
| eventID lookup (a value in one event) | 33.2 | 15.7 | -53% |
| Field search, first page (7,871 matches) | 227.5 | 147.4 | -35% |
| Rare field value (1 match) | 11.9 | 9.0 | -24% |
| Bare word (7,885 matches) | 233.5 | 172.5 | -26% |
| Denied count | 48.1 | 27.8 | -42% |
| Git page | 25.7 | 16.2 | -37% |
| Okta page | 75.2 | 43.2 | -43% |
| Top ten (count by field) | 91.6 | 58.1 | -37% |

The count of every event (1.0 ms) reads no chunk and did not change.

## With four scan workers and four callers

The same index and code, with four scan worker processes (`--workers 4`). The first
three columns are the warm p50 of a query run alone, over 12 runs. The last three are 72
queries of a mix (`_id`, field, bare word, denied count, Git page, Okta page) from four
callers at a time. One run each, and the mix lasts one to two seconds.

| | Field | Bare word | Top ten | Queries/s | Mix p50 | Mix p95 |
|---|---:|---:|---:|---:|---:|---:|
| Before, index written with 5 | 81.4 | 102.6 | 46.3 | 31.7 | 122.5 | 238.4 |
| After, index written with 5 | 54.3 | 80.2 | 35.8 | 44.7 | 85.1 | 180.8 |
| After, `TRAILGREP_CHUNK_DEFLATE_WITHIN=30` | 34.7 | 43.3 | 33.9 | 77.2 | 48.1 | 97.1 |

On the same index the mix went from 31.7 to 44.7 queries a second (+41%).

## The reader by itself

One chunk of about 8,000 events, opened and asked one thing, timed in Rust without Python
(a 33-line program that links the crate; 50 rounds over the 22 chunks). Milliseconds per
chunk.

| Call | LZMA2 chunk, before | after | DEFLATE chunk, before | after |
|---|---:|---:|---:|---:|
| Open | 0.33 | 0.33 | | |
| Read 1 row | 9.0 | 7.4 | 4.0 | 2.4 |
| Read 100 rows | 12.3 | 10.8 | 6.2 | 4.7 |
| Group by one field (`keys`) | 2.06 | 1.76 | 1.73 | 1.38 |
| Times of every row (`times`) | 2.57 | 2.25 | 1.98 | 1.50 |

"Before" for `keys` and `times` is the first version of the two calls, before the shapes
were built on demand and the whole rows read in one pass. Reading one row spent 41% of its
time building the shapes of all tables and 15% freeing them; that is the 1.6 ms that went.
What is left is mostly decompression, which the next section is about.

## How much is stored with DEFLATE

A chunk is about 18 compressed streams. The writer compresses each stream with DEFLATE
and with LZMA2 and keeps DEFLATE when it is at most a set percentage larger, because
DEFLATE is read several times faster. `TRAILGREP_CHUNK_DEFLATE_WITHIN` is that
percentage (0 to 1000).
It was 5 in the code; **the default is 30 since this change**, and 5 writes chunks as
before. With 5, LZMA2 was kept for 71 of the 97 streams of six chunks, and reading
every stream of a chunk took 5.4 ms; with 20 it took 3.5 ms, with 30 1.8 ms, and with
DEFLATE alone 0.9 ms.

The same events written four ways, searched with the code after the change:

| Written with | Live bytes | Size | `_id` | eventID | Field | Rare | Bare word | Denied | Git | Okta | Top ten |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `TRAILGREP_CHUNK_DEFLATE_WITHIN=5` (the default before) | 15,757,673 | | 18.4 | 15.7 | 147.4 | 9.0 | 172.5 | 27.8 | 16.2 | 43.2 | 58.1 |
| `TRAILGREP_CHUNK_DEFLATE_WITHIN=20` | 15,987,879 | +1.5% | 14.3 | 12.8 | 115.9 | 7.6 | 127.0 | 24.0 | 14.2 | 38.9 | 53.1 |
| `TRAILGREP_CHUNK_DEFLATE_WITHIN=30` (the default now) | 16,268,252 | +3.2% | 12.8 | 11.4 | 94.6 | 6.5 | 99.3 | 23.5 | 11.4 | 31.4 | 51.9 |
| `TRAILGREP_CHUNK_COMPRESSION=deflate` | 16,938,153 | +7.5% | 12.1 | 10.8 | 84.0 | 5.5 | 85.2 | 23.9 | 10.3 | 30.7 | 52.9 |

With the code before the change, the DEFLATE index gave: `_id` 15.3, eventID 30.0, field
168.9, rare 8.7, bare word 147.8, denied 45.6, Git 22.6, Okta 64.2, top ten 90.3.

- Against the index written with 5 and the code before the change, 30 with the new code
  is 58% faster on the field search and 57% on the bare word, for 3.2% more storage.
- The counts (denied, top ten) gain little from the setting: they read few streams.
- The setting is a choice between storage and latency for whoever runs the index. An
  index may hold chunks written with different values.

### On other events

The same comparison on samples of three public sets of logs: the first 80,000 events of
the flaws.cloud CloudTrail set, 60,000 Kubernetes audit events and the first 80,000 Zeek
DNS events of MACCDC 2012. Each sample was ingested into an index of its own with 5,
with 30 and with `deflate`, in chunks of 8,000 events, and searched with the code after
the change. Figures are the p50 in milliseconds over 25 runs, the three indexes taking
turns in every round. Every answer was the same on the three indexes of a sample.

| Events | Written with | Index bytes | Size | One event | Field | Rare value | Bare word | Count | Count by field |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CloudTrail | 5 | 6,871,434 | | 10.9 | 21.4 | 20.6 | 51.2 | 10.8 | 16.8 |
| | 30 | 6,920,801 | +0.7% | 9.1 | 14.8 | 13.2 | 42.3 | 8.5 | 10.4 |
| | `deflate` | 6,920,797 | +0.7% | 9.3 | 14.8 | 13.1 | 42.3 | 8.4 | 10.3 |
| Kubernetes audit | 5 | 2,614,655 | | 11.5 | 17.4 | 21.0 | 50.3 | 10.7 | 13.1 |
| | 30 | 2,683,032 | +2.6% | 10.0 | 13.4 | 16.0 | 40.8 | 7.7 | 9.8 |
| | `deflate` | 3,005,267 | +14.9% | 7.2 | 10.9 | 11.7 | 23.6 | 6.4 | 8.7 |
| Zeek DNS | 5 | 1,386,844 | | 4.8 | 14.6 | 16.2 | 22.5 | 5.3 | 12.7 |
| | 30 | 1,441,534 | +3.9% | 3.8 | 10.7 | 10.5 | 16.2 | 3.8 | 9.1 |
| | `deflate` | 1,509,341 | +8.8% | 3.3 | 10.1 | 9.0 | 13.6 | 3.7 | 9.1 |

The queries: an id that one or two events have; the first page of a common field value
(78,568, 43,015 and 39,140 matches); a rare field value (266, 828 and 712 matches); a
bare word (78,568, 13,220 and 16,099 matches); a count of one field value; a count by a
field over every event. Index bytes are the chunks, the word index and the footers.

- With 30 every search took less time than with 5, by 13% to 38%, for 0.7% to 3.9% more
  storage. On the generated events it is 11% to 42% for 3.2%.
- On the CloudTrail sample the chunks written with 30 are as large as those written
  with `deflate`, and are searched in the same time.
- On the Kubernetes sample `deflate` takes the bare word from 41 ms to 24 ms, for 14.9%
  more storage where 30 takes 2.6%.
- Writing took the same time with 5 and with 30 (8.9 and 8.8 s, 8.0 and 7.9 s, 7.3 and
  7.3 s): the writer compresses every stream both ways.
- 30 was never slower than 5 and never cost more than 3.9% on the four sets, which is
  why it is the default.

## Checks

- The Rust unit tests (35) on macOS and on Linux (`rust:1-slim-bookworm`).
- `keys` against the `leaves` of the Python reader, and `times` against the parser of the
  search, on every corpus of the reader tests, on random events and on the 22 chunks of
  this index (242 groupings): equal everywhere.
- 90 random filters with pages, sorts and aggregations over an index that has whole-kept
  rows: the same answers with the two calls, without them, with the Python reader and
  with worker processes (`tests/engine/test_chunk_native_keys.py`).

## Reproducing

From the root of a checkout:

```sh
native/build.sh
lab=$(mktemp -d)
export PYTHONPATH="$PWD/src:$PWD" TRAILGREP_CHUNK_ROWS=8000 TRAILGREP_CHUNK_NATIVE=require
python3 -m bench.gen --out "$lab/source" --gb .25
python3 -m bench.harness.chunk_tradeoffs prepare "$lab/source" "$lab/prepared"
TRAILGREP_CHUNK_DEFLATE_WITHIN=5 \
    python3 -m bench.harness.chunk_tradeoffs build "$lab/prepared" "$lab/within-5"
python3 -m bench.harness.chunk_tradeoffs build "$lab/prepared" "$lab/within-30"
python3 -m bench.harness.chunk_tradeoffs read "$lab/within-5" "$lab/after.json" \
    --workers 0 --rounds 15 --clients 0
```

For the figures before the change, run `read` on the same index with the `src` folder and
the library of the commit before, and pass the file it writes as `--compare` to the later
runs: a run stops with `answer differs from control` when an answer is not the one in
that file. `--workers 4 --rounds 12 --clients 4` gives the run with workers.
`build` prints the size of the index it wrote. The index of the 30 row was built by
setting the share in the code, before the setting existed; built again with the setting
it came to 16,268,244 bytes, 8 fewer.

## Limits

- One laptop and an index on local disk. An index in a bucket was not measured, and the
  run with workers and callers is one short run.
- Generated events of three sources, and for the setting three samples of public logs.
  Other logs have other shapes; the share of whole-kept rows and of fields that differ
  in every row decides how much each change gives.
- The three samples are parts of public sets that are not in the repository, and the
  script that ran them is not in it either. Other work ran on the machine during those
  runs; the least time of each query is within 1 ms of its p50.
- 2,048 different values in a chunk is where a filter is answered through its words
  instead of by grouping (`TRAILGREP_CHUNK_GROUP_VALUES`). The default was chosen from
  this data: checking a value took about 3 microseconds and finding a word in a chunk 3
  to 9 milliseconds. At the two ends of the setting the answers were the same and some
  searches slower: with 0 the denied count took 156 ms and the Okta page 182 ms, with
  1,000,000 the eventID lookup took 36 ms (3 runs each, while other work ran on the
  machine). Nothing between was measured.
