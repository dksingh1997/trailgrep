# Trailgrep chunk storage and search benchmarks

26 December 2026 · Local branch `perf/chunk-footprint-latency` · Base `3395ca7` · Engine `f1d9377` · [Harness](../harness/chunk_tradeoffs.py) · [Measurements](chunk-tradeoffs.json)

## What I would ship

Keep 8,000 rows and automatic compression as the default. The branch indexed **11.8% more events per second** and handled **13.5% more searches per second** on the full Docker run, with the same chunk and token bytes as the control. Concurrent p95 improved by 13.8%. Median concurrent latency rose from 229 to 240 ms in that pass. Small differences vary between runs.

For a service dominated by field searches, free text and counts, test **16,000 rows and DEFLATE** first. It used 2.1% more storage than the original while indexing 29.7% faster and serving 58.7% more queries per second. Concurrent p95 fell 40.4%. The price is visible on point lookups. CloudTrail eventID p50 increased from 31 to 43 ms. Choose **8,000 rows and DEFLATE** if those lookups matter more and the additional 7.2% storage fits.

For retention where bytes take priority, **16,000 rows with automatic compression** reduced the live index by 4.35% and slowed point lookups. This option needs only the existing row setting. The measurements below show why there is no single best choice.

## Full synthetic run in local Docker

One writer indexed the same 388,198 events from 410 generated files. The source contained 256,581 CloudTrail, 52,201 Okta and 79,416 GitHub events. It occupied **550,326,223 raw bytes** or **55,272,620 gzip bytes**. The containers used Linux arm64, Python 3.12.16, the local native reader, a mounted local filesystem and disabled networking. Each row is a separate build and read, in the order original, branch default, DEFLATE 8k, DEFLATE 16k, auto 16k. Four scan workers served four concurrent callers.

| Writer | Events/s | 16k batch p50 / p95 (s) | Queries/s | Concurrent p50 / p95 (ms) | Live MB |
|---|---:|---:|---:|---:|---:|
| Original 8k auto | 6,685 | 2.51 / 2.96 | 15.50 | 229 / 433 | 34.30 |
| Branch 8k auto | 7,476 | 2.21 / 2.67 | 17.59 | 240 / 373 | 34.30 |
| Branch 16k auto | 7,455 | 2.23 / 2.85 | 17.24 | 220 / 389 | 32.80 |
| Branch 8k DEFLATE | 8,596 | 1.90 / 2.45 | 24.07 | 181 / 264 | 36.75 |
| Branch 16k DEFLATE | 8,669 | 1.88 / 2.54 | 24.60 | 162 / 258 | 35.03 |

### Storage after compaction

These are additional logical bytes for one searchable copy. The first two columns of bytes cover the stored event data and word index. Footers account for the rest of the segment sizes. The percentages use uncompressed source bytes. Keeping the original gzip files also costs 55.27 MB. The measurement excludes replication, object versions, old segments waiting for collection, request charges, reader caches, and the raw source. S3 usage and network latency were not measured.

| Writer | Chunks | Chunk bytes | Token index bytes | Footer bytes | Live bytes | Raw share |
|---|---:|---:|---:|---:|---:|---:|
| Original 8k auto | 50 | 28,030,779 | 6,259,410 | 6,583 | 34,296,772 | 6.23% |
| Branch 8k auto | 50 | 28,030,779 | 6,259,410 | 6,579 | 34,296,768 | 6.23% |
| Branch 16k auto | 25 | 27,136,566 | 5,662,128 | 5,239 | 32,803,933 | 5.96% |
| Branch 8k DEFLATE | 50 | 30,485,562 | 6,259,410 | 6,576 | 36,751,548 | 6.68% |
| Branch 16k DEFLATE | 25 | 29,364,143 | 5,662,128 | 5,247 | 35,031,518 | 6.37% |

### Indexing time

The writer made 26 ingest calls, including 23 full batches of 16,000 events. Batches stop at source boundaries. Ingest includes synchronous merges. Encoding and token-index construction are measured inside the writer, including any final compaction work, and are not additive to ingest time. Final compaction is shown separately. Each build started in a fresh directory.

| Writer | Ingest (s) | Encoding (s) | Token-index build (s) | Final compact (s) |
|---|---:|---:|---:|---:|
| Original 8k auto | 58.07 | 30.60 | 1.23 | 2.42 |
| Branch 8k auto | 51.93 | 30.56 | 1.21 | 2.40 |
| Branch 16k auto | 52.07 | 30.45 | 0.87 | 2.68 |
| Branch 8k DEFLATE | 45.16 | 23.67 | 1.24 | 2.39 |
| Branch 16k DEFLATE | 44.78 | 23.47 | 0.86 | 2.48 |

### Search latency

Each cell is warm p50 / p95 in milliseconds from 12 sequential executions per query, rotating the order after a first pass. With 12 observations, nearest-rank p95 is the largest observation. Treat that number as directional. Each concurrent run used a separate set of 72 calls, evenly split across event ID, GetObject field, GetObject bare word, AccessDenied count, Git clone, and Okta session start.

| Query | Original 8k | Branch 8k auto | Branch 16k auto | 8k DEFLATE | 16k DEFLATE |
|---|---:|---:|---:|---:|---:|
| Event _id | 27.1 / 33.6 | 19.1 / 22.6 | 36.1 / 37.5 | 16.5 / 18.6 | 27.4 / 28.8 |
| CloudTrail eventID | 31.3 / 44.4 | 27.2 / 28.5 | 51.6 / 57.6 | 24.3 / 27.7 | 42.8 / 46.9 |
| GetObject field | 140.2 / 175.4 | 117.9 / 139.6 | 127.7 / 146.5 | 93.5 / 115.4 | 92.7 / 113.8 |
| One rare field hit | 7.2 / 10.3 | 3.8 / 5.5 | 4.5 / 8.2 | 3.6 / 5.6 | 4.5 / 7.9 |
| GetObject bare word | 183.4 / 197.0 | 156.4 / 167.7 | 164.3 / 182.7 | 101.2 / 114.8 | 98.8 / 112.6 |
| AccessDenied count | 41.8 / 48.1 | 33.7 / 40.8 | 28.7 / 30.9 | 29.4 / 31.8 | 25.3 / 27.3 |
| Git clone page | 69.4 / 92.4 | 49.0 / 93.9 | 48.4 / 101.3 | 40.4 / 60.4 | 40.0 / 85.3 |
| Session start page | 92.5 / 111.6 | 55.6 / 77.7 | 52.8 / 81.0 | 51.9 / 68.0 | 58.1 / 71.0 |
| Top ten event names | 100.3 / 109.9 | 90.2 / 93.7 | 81.7 / 110.9 | 81.2 / 87.4 | 75.6 / 81.1 |
| All events count | 4.7 / 13.8 | 1.6 / 3.5 | 1.3 / 1.5 | 1.6 / 2.0 | 1.5 / 1.7 |

### Scan workers on the same branch 8k auto index

Four clients, eight warm rounds and 48 concurrent queries per setting. Zero runs inside the caller process. The worker count is a per-reader cost. Multiple replicas and concurrent writers also need CPU and memory.

| Workers | Bare word p50 (ms) | Groups p50 (ms) | Queries/s | Concurrent p95 (ms) |
|---:|---:|---:|---:|---:|
| 0 | 456.7 | 221.7 | 12.84 | 620 |
| 2 | 273.3 | 137.8 | 9.78 | 860 |
| 4 | 162.0 | 86.7 | 16.82 | 387 |
| 8 | 98.9 | 65.4 | 30.53 | 199 |

At four clients the two-worker pool delivered less throughput than running in the caller. The normal application can already select up to eight workers automatically, depending on the launch method and CPU count. On this host, eight workers were much faster than four. Check available cores before setting `TRAILGREP_CHUNK_SCAN_WORKERS=8` on several readers.

### Eight-worker confirmation

Each configuration ran twice with eight scan workers and the same four callers, first in table order and then in reverse order. The warm-up and query mix matched the four-worker test. Each pass included 72 concurrent searches. Throughput divides 144 by the combined elapsed seconds. The p95 range shows the lower and higher pass p95s.

| Index and reader | Pooled queries/s | Concurrent p95 range (ms) | ID p50 range (ms) |
|---|---:|---:|---:|
| Original 8k auto | 24.98 | 255–259 | 24.9–25.6 |
| Branch 8k auto | 30.96 | 201–212 | 19.8–20.3 |
| Branch 8k DEFLATE | 39.67 | 154–164 | 16.5–17.4 |
| Branch 16k DEFLATE | 40.95 | 147–158 | 28.5–28.9 |

## Repeat checks and attribution

- A separate 96,000-event Docker run alternated writers in branch, original, original, branch order. Original builds took 13.83 and 13.89 s, compared with 12.37 and 12.66 s for the branch. The aggregate throughput gain was 10.7%.
- The same 96,000-event index was read in original, branch, branch, original order with 20 rounds per pass. Across 240 concurrent requests per revision, pooled throughput rose from **41.88 to 59.69 queries/s**. Per-pass p95 ranges were 163–172 ms and 124–127 ms respectively. These timings have fewer chunks to scan than the full run.
- On macOS 15.8.2 arm64, Python 3.9.6, the full 388,198-event same-index comparison used the same order, 12 rounds per pass. Pooled concurrent throughput increased from **14.28 to 17.15 queries/s**. Across the two passes the common field median fell from 142–148 to 117–124 ms, and the grouped query from 101–103 to 87–89 ms. UUID and rare-hit latency did not consistently improve.
- Host indexing jumped from 1,838 events/s to 5,667 after changing UTC formatting and to 6,200 with the remaining writer changes. A 12,000-event host profile spent 4.71 of 7.64 seconds in `strftime`. The Linux result is the better sizing guide for a Linux deployment. The host speedup is platform-specific. A later run on the same machine did not show this jump: see the second check below.
- Full macOS builds confirmed the direction of the compression results. At 8k, auto gave 16.68 queries/s and DEFLATE 24.05. At 16k the figures were 16.62 and 25.47. The DEFLATE prototype and final writer produced identical chunk and token byte counts at both sizes. Small footer differences reflect build metadata.

### When token reuse costs more

A separate host microbenchmark timed only `_add_all_tokens` on a single 8,000-row chunk with 16 string values per event. It reset the token set and per-chunk cache on each of seven iterations. Two median measurements for repeating values were 65.0 and 65.1 ms on the original, then 8.0 and 7.9 ms on the branch. For 128,000 unique random strings, the original took 44.8 and 44.6 ms, while the branch took 62.0 and 64.3 ms. The cache reached its 32,768-entry bound. This is extra work for fields dominated by unique IDs. The full mixed-source writer still improved. Benchmark that distribution separately before choosing capacity for a high-cardinality service.

To reproduce, prebuild each event’s list with `f"field-{i}-{n%8}"` for column i and row n, or use sequential `f"{rng.getrandbits(64):016x}"` from `random.Random(121)` for the unique case. In a timed loop call the original function with the list and token set, or pass the per-chunk set as the third argument on the branch. The original emits one extra separator token in both cases. The two runs per revision were ordered original, branch, branch, original.

## A second check, commit by commit

A separate pass after the branch was finished, to see what each change does by itself and
whether the figures above hold on another run. It used the same harness on macOS arm64
with Python 3.9.6 and the native reader, in one process without scan workers or
concurrent callers, on 172,989 generated events (250.8 MB raw: 115,517 CloudTrail, 23,478
Okta, 33,994 GitHub; `--gb .25`, default seed). Every revision was built three times in a
fresh folder, one after the other in the order of the table, and each figure is the
median of those builds. Latencies are the warm p50 in milliseconds over 12 runs of
a query. Other test runs shared the machine, so differences of a few percent are noise.
Every answer was compared with the original's and matched.

Each row adds one commit to the row above it.

| Revision | Events/s | Live MB | `_id` | eventID | Field | Bare word | Denied count | Git page | Okta page | Top ten |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Original | 5,571 | 15.76 | 31.4 | 36.1 | 310.7 | 296.5 | 65.0 | 59.6 | 117.3 | 128.2 |
| + timestamps | 5,684 | 15.76 | 32.1 | 36.3 | 312.6 | 295.0 | 64.0 | 59.8 | 116.9 | 126.4 |
| + page and one hit | 5,638 | 15.76 | 30.2 | 35.8 | 254.8 | 257.5 | 66.0 | 30.3 | 83.5 | 128.5 |
| + `_id` lookup | 5,656 | 15.76 | 23.7 | 36.6 | 255.1 | 261.7 | 66.9 | 30.9 | 84.9 | 130.2 |
| + words of repeated values | 6,128 | 15.76 | 23.0 | 36.0 | 249.2 | 257.8 | 65.0 | 30.5 | 83.7 | 127.8 |
| + empty cells, one-field groups | 6,006 | 15.76 | 22.5 | 36.4 | 254.6 | 262.8 | 54.6 | 30.1 | 84.2 | 104.1 |
| + compression option, left at auto | 6,014 | 15.76 | 22.8 | 36.9 | 254.3 | 262.3 | 55.4 | 29.6 | 84.2 | 102.4 |

- The timestamp change is within noise here. Timed by itself, a call of `to_rfc3339`
  took 1.4 µs with `strftime` and 0.8 µs without. The jump from 1,838 to 5,667 events/s
  reported above
  did not show: the original indexed 5,571 events/s on this machine. Why the
  earlier profile spent most of its time in `strftime` was not found; do not size
  anything by it. The change is kept for the small gain and because on Linux `strftime`
  writes a year before 1000 without its leading zeros.
- Asking for the page and one more hit is the largest change for a first page: the Git
  page went from 60 to 30 ms and the Okta page from 117 to 83 ms. Against a
  local Quickwit 0.9.3 node, a first page of 10 events of a 63,994-event index went from
  47 to 6 ms and one of 100 events to 11 ms, with one request each before and after.
- The `_id` lookup, the words of repeated values and the two reader changes each show
  in the figure they are for: `_id` -22%, events/s +8%, denied count -16%
  and top ten -19% against the row before.
- One 8,000-event chunk with 16 strings an event, timed by itself: 62 ms before and 8 ms
  after when the values repeat, 43 ms before and 63 ms after when all 128,000 differ.
  That agrees with the microbenchmark above.

The settings, each against the original:

| Writer | Events/s | Live MB | `_id` | eventID | Field | Bare word | Denied count | Git page | Okta page | Top ten |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Original, 8k auto | 5,571 | 15.76 | 31.4 | 36.1 | 310.7 | 296.5 | 65.0 | 59.6 | 117.3 | 128.2 |
| Branch, 8k auto | 6,014 | 15.76 | 22.8 | 36.9 | 254.3 | 262.3 | 55.4 | 29.6 | 84.2 | 102.4 |
| Branch, 8k DEFLATE | 6,737 | 16.94 | 18.0 | 32.0 | 182.7 | 162.6 | 49.3 | 22.5 | 69.1 | 96.9 |
| Branch, 16k DEFLATE | 6,696 | 16.06 | 30.1 | 58.3 | 172.8 | 149.3 | 42.7 | 28.5 | 73.3 | 88.9 |
| Branch, 16k auto | 6,086 | 14.97 | 39.2 | 67.3 | 240.5 | 238.5 | 46.2 | 36.7 | 87.2 | 91.4 |

DEFLATE at 8,000 rows: +7.5% storage, +21% events/s, field search -41%, bare word -45%.
DEFLATE at 16,000 rows: +1.9% storage, +20% events/s, field search -44%, bare word
-50%, and the eventID lookup +61%. Automatic compression at 16,000 rows: -5.0%
storage and the eventID lookup +86%. The direction and the order of the settings are those
of the Docker run above; the sizes of the gains differ, as the data, the platform and
the number of workers do.

## Storage and codec experiments

The short sweep used the first 64,000 CloudTrail, 16,000 Okta and 16,000 GitHub events in file order on macOS. It includes two default controls to expose timing noise. All sizes are decimal MB. The bundle target is in KiB. Each setting ran once, apart from the control. The last three DEFLATE combinations had ten warm rounds each, the rest seven. Reader optimizations were being tested during this exploratory sweep. Use the full Docker table to compare revisions.

| Run | Chunk rows | Batch rows | Mode | Bundle | Live MB | Size change | Events/s | ID p50 (ms) | Queries/s |
|---|---:|---:|---|---:|---:|---:|---:|---:|---:|
| base8 | 8,000 | 16,000 | default | 64 | 8.333 | +0.00% | 5,981 | 20.6 | 47.2 |
| repeat | 8,000 | 16,000 | default | 64 | 8.333 | +0.00% | 6,132 | 20.2 | 58.2 |
| small | 4,000 | 16,000 | default | 64 | 8.940 | +7.28% | 6,050 | 12.0 | 49.5 |
| short | 8,000 | 4,000 | default | 64 | 8.940 | +7.28% | 6,202 | 12.2 | 42.3 |
| tight8 | 8,000 | 16,000 | tight | 64 | 8.323 | -0.13% | 5,774 | 21.5 | 50.5 |
| bundle8 | 8,000 | 16,000 | default | 256 | 8.250 | -1.00% | 6,123 | 24.1 | 41.1 |
| bigger | 16,000 | 16,000 | default | 64 | 7.912 | -5.06% | 6,149 | 38.0 | 56.9 |
| bundle16 | 16,000 | 16,000 | tight | 256 | 7.873 | -5.53% | 6,150 | 44.2 | 47.7 |
| largest | 32,000 | 32,000 | default | 64 | 7.653 | -8.16% | 6,064 | 63.3 | 30.1 |
| tight32 | 32,000 | 32,000 | tight | 256 | 7.621 | -8.55% | 6,114 | 64.9 | 29.2 |
| fast | 8,000 | 16,000 | fast | 64 | 12.147 | +45.76% | 9,235 | 17.3 | 75.3 |
| deflate | 8,000 | 16,000 | deflate | 64 | 8.908 | +6.89% | 7,109 | 14.7 | 83.1 |
| deflate12 | 12,000 | 12,000 | deflate | 64 | 8.643 | +3.71% | 7,112 | 21.6 | 77.0 |
| deflate16 | 16,000 | 16,000 | deflate | 64 | 8.432 | +1.18% | 6,780 | 27.9 | 75.9 |
| deflate32 | 32,000 | 32,000 | deflate | 64 | 8.153 | -2.17% | 6,821 | 52.1 | 30.7 |

- Forcing the fast column planner and light compression increased storage by about **46%**. Keeping dense column planning but skipping LZMA2 gave a smaller storage penalty and high throughput.
- Requiring the smallest stream every time (`tight`) saved just 0.13% at 8k. Increasing the group target from 64 to 256 KiB saved 1.0% there and increased point-read work.
- A 4,000-event writer batch with the default 8,000-row ceiling produced 24 chunks, the same as 4,000-row chunks on this sample. Both cost about 7.3% more than the control. Use full batches before raising the row ceiling.
- The tight 32k / 256 KiB combination saved 8.5% on the subset and took about 65 ms per ID lookup versus 20–21 ms for the control. The last two source types have only 16,000 rows each here. The point-read cost makes 32k a poor general default here.

## Changes and correctness

- Format aware UTC datetimes without calling `strftime` for every timestamp. The fraction still comes from the original value, including nanoseconds where supported.
- Tokenize repeated short ASCII values once per chunk. The set is limited to 32,768 values of at most 200 characters. Unicode folding remains per row. The old separator could introduce a spurious `x` token. Numeric pairs now stay within a single value.
- Keep the exact ordinal that passed the file and event ID check if another writer advances the shared hint. A deterministic interleaving test exercises this race.
- Ask for the requested page plus one hit when every candidate can be accepted. Keep the larger candidate budget for row verification and full scans. Avoid the generic matcher for simple exact ID terms. Keep duplicate IDs in the totals.
- Skip unnecessary per-row work for empty native columns and unfiltered single-string grouping. Missing, repeated and multi-valued leaves are covered by tests.
- Retry a local listing up to eight times when a commit retires a receipt while it is being inspected. The deterministic regression returned zero events with a lower-bound count before this fix, even though one was committed. With the fix the result was exactly one. Genuinely lost receipts still flag the answer as partial. This change and its tests came from the concurrent local work on main.
- Add a writer option that skips LZMA2 and retains the existing column plan and file format. It applies to newly encoded chunks. Compaction can copy existing chunks without re-encoding them, so changing the setting does not instantly change the stored size.

### Verification

Every one of the five full Docker indexes and all six full host builds in the measurements file passed a complete native-reader audit of all 388,198 events. No missing, duplicate or changed events were detected. Every recorded read matched the appropriate control. The original native reader ran the ten-query set and concurrent searches against the branch’s 8k DEFLATE index. On Linux and macOS the original pure Python reader independently verified all 388,198 events of the 16k DEFLATE index. No format migration was needed.

The harness compares hashes from key-sorted JSON of every visible event against the reference engine’s stored representation, keyed by unique ID. It rejects extra, missing, changed or repeated IDs on this synthetic input. Every benchmark query must have an exact result and no partial flag. The harness checks field counts and top-ten groups against the input and compares the total and ordered response with the control on every query, including the bare word. Page checks cover the first 100 events. The storage audit covers all events independent of paging.

The final focused suite passed **718 tests**, including codec, IDs, sparse values, query paging, grouping, publication, configuration and the new benchmark itself. Five consecutive stress runs passed all six thread and process cases each time.

The initial broader run recorded **9,682 passed, five skipped, 30 deselected and five failures**. The two concurrent receipt failures passed after the fix. Two native discovery tests passed after installing the already-built library in the isolated checkout’s default build directory. These four checks are included in the focused rerun. The remaining architecture check, `test_the_lower_packages_import_only_what_the_table_allows`, failed identically on a clean copy of the original commit because the metadata store imports the core tenant validator. This branch keeps that unrelated rule intact. The entire broad suite was not repeated after the final edits.

## Reproducing the experiment

Run from the benchmark branch root with the native reader built. The shell example uses an isolated directory under the ignored benchmark output tree. Both revisions run the same harness. Preserve the path order for the original revision so the benchmark package sees the original source first. The example runs on the host. The Linux commands below describe the container mounting used for the main table.

```bash
set -eu
mkdir -p bench/out
lab=$(mktemp -d "$PWD/bench/out/tradeoffs.XXXXXX")
mkdir "$lab/original"
git archive 3395ca7 src | tar -x -C "$lab/original"
export PYTHONPATH="$PWD/src:$PWD"
export TRAILGREP_CHUNK_NATIVE=require
# Use the absolute path of the local build on your platform.
export TRAILGREP_NATIVE_LIB="$PWD/native/target/release/libtrailgrep_core.dylib"
python3 -m bench.gen --out "$lab/source" --gb .55 --days 2 --seed 121 \
    --workers 5 --min-file-kb 1024
python3 -m bench.harness.chunk_tradeoffs prepare "$lab/source" "$lab/prepared"
run_case() {
    name=$1 rows=$2 mode=$3
    shift 3
    TRAILGREP_CHUNK_ROWS="$rows" python3 -m bench.harness.chunk_tradeoffs \
        build "$lab/prepared" "$lab/$name" --mode "$mode" --batch 16000
    python3 -m bench.harness.chunk_tradeoffs read "$lab/$name" "$lab/$name.json" \
        --workers 4 --clients 4 --rounds 12 "$@"
    python3 -m bench.harness.chunk_tradeoffs verify "$lab/prepared" "$lab/$name"
}
( export PYTHONPATH="$lab/original/src:$PYTHONPATH"
  run_case original 8000 default )
run_case tuned 8000 default --compare "$lab/original.json"
run_case deflate8 8000 deflate --compare "$lab/original.json"
run_case deflate16 16000 deflate --compare "$lab/original.json"
run_case dense16 16000 default --compare "$lab/original.json"
```

For Linux, the locally cached `trailgrep:local` image contained the native library. The function below takes an absolute source root, row ceiling, and the harness subcommand and arguments. Run it after the prepare step above. Substitute `"$lab/original"` for `"$PWD"` for the control. Use a new index directory per build, then the same read and verify arguments as above. The measured Docker runs compared against the first full host control. The host also audited the Docker files with the native reader.

```bash
docker_case() {
    code=$1 rows=$2
    shift 2
    docker run --rm --pull=never --network none --no-healthcheck -w /work \
      -v "$code/src:/work/src:ro" -v "$PWD/bench:/work/bench:ro" \
      -v "$lab/prepared:/input:ro" -v "$lab/docker:/out" \
      -e PYTHONPATH=/work/src:/work -e TRAILGREP_CHUNK_ROWS="$rows" \
      -e TRAILGREP_CHUNK_NATIVE=require \
      -e TRAILGREP_NATIVE_LIB=/opt/trailgrep/app/src/trailgrep/_native/libtrailgrep_core.so \
      --entrypoint python trailgrep:local -B -m bench.harness.chunk_tradeoffs "$@"
}
mkdir "$lab/docker"
docker_case "$lab/original" 8000 build /input /out/base
docker_case "$lab/original" 8000 read /out/base /out/base.json --rounds 12
docker_case "$PWD" 16000 build /input /out/deflate16 --mode deflate
docker_case "$PWD" 16000 read /out/deflate16 /out/deflate16.json --rounds 12 \
    --compare /out/base.json
docker_case "$PWD" 16000 verify /input /out/deflate16
```

For the sweep add `--sample` to build and use the batch, mode and bundle from the table. Pass bundle in bytes. The first control of that subset needs its own comparison file. For worker comparisons, use the same built index and change only `--workers`. Modes `tight` and `fast` and group size overrides are experiments in the harness. Operators can select the measured DEFLATE option with `TRAILGREP_CHUNK_COMPRESSION=deflate`, and the larger ceiling with `TRAILGREP_CHUNK_ROWS=16000`. Unset both to revert to the defaults for future writes.

## Measurement limits

Source parsing, transforms and writing normalized JSON lines run once outside the timer. The input replay, test bookkeeping, final compaction, and correctness audits are excluded from events/s. Query latency measures execution after parsing and before serializing results. Concurrent throughput also includes checking the answers. There is no HTTP, remote storage, artificial cache flush, multi-node failover or simultaneous write traffic in these search measurements. The tests shared a workstation with other local checks. Use the larger comparisons and repeated directions over small differences. The 24 GB fleet and failure-injection test from the previous review was outside this 550 MB experiment. Treat these figures as engine-level comparisons only.
