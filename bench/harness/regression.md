# Checking full 24 GB Docker runs

Run from the repository root with at least three independent timed runs of
each revision. Alternate baseline and candidate on the same idle hardware.
Keep input, CPU and memory limits, build flags and workload fixed. Each run
starts with an empty store and records the full Git SHA. One side must contain
exactly one revision and the other side a different revision.

## Build the timed evidence

Use a clean, separate Git worktree for each measured revision. Run the
comparison from the candidate checkout. The baseline must be its merge base
with the tracking branch `origin/main`, the sole remote tracking `main`,
or local `main` in a repository with no such remote ref. Use `--base-ref`
to name a different target explicitly. The controller
runs timed requests separately from the paced fleet clients. Keep the
original captures private. Use an independent source inventory containing
`files`, `raw_bytes`, `events`, `source_sha256_matches`, `create`, `denied`
and `groups` (the top ten event names mapped to counts). The first four values
must be 200, 23892234520, 19392070 and 200.

```sh
export PYTHONPATH="$PWD/src:$PWD"
python3 -m bench.harness.timed_metrics \
  --run "$capture" --oracle "$verified_source" --out "$capture/metrics.json" \
  --tree "$measured_checkout" --record "$lab_controller"
```

Supply a trusted timed controller as `lab_controller`. The wrapper runs
it inside the measured checkout and passes absolute paths in
`TRAILGREP_CAPTURE_DIR` and `TRAILGREP_ORACLE_FILE`. The controller must
append events to the existing `events.jsonl` and create `logs/` under
that directory. The wrapper records the checkout SHA and oracle digest
before launching the controller and checks the worktree again on exit.
It writes `capture.json` with SHA-256 checksums of the event log, revision,
inventory and every log file. To recompute the report from those inputs,
omit `--record` and use a fresh output path. Historical recordings without
these checksums cannot certify a revision. The original lab controller
itself is external and is required for new timed measurements.

The capture contains a `revision` file, controller `events.jsonl` and `logs/`.
Keep command start, exit, kill request, kill, restart, inventory and completion
events with timestamps on one clock. Supply the original command outputs
(`health`, `status`, `restatus`, `restart0` through `restart5`, `verify`,
`verified_fields`, `runendstats`) as `.out` files. Include the `WRITE` records
from each writer and replacement and `AT_SCAN` records from the killed readers
in their `.err` files. Preserve all JSON lines from the single-client phases
(`known`, `bench`, `cold`, `swept_check`, `size`, `runwarmer`), both `mixed` and
`drill` streams and four streams per `pressure`, `varied`, `runfresh`, `runrepeat`
and `runsteady` phase. Multi-client filenames have zero-based suffixes, for
example `runsteady0.out`. The recorder layout uses six writers, batches of
16,000, 64 partitions and 30-second leases. The producer validates outcomes,
recomputes latencies and rates, and refuses to overwrite existing evidence.

## Compare the two revisions

Store the per-run summaries in the layout below. Include candidate fleet
reports for **both** monitored plans. Repeat the Docker procedure below to
produce them. A report whose revision differs from the timed candidate fails.

The candidate evidence must name `HEAD` and the baseline evidence its merge
base. An earlier commit is accepted in place of either one when it is an
ancestor of that commit and nothing differs between the two under `src`,
`native`, `pyproject.toml`, `bench/harness` or `deploy`. A later commit that
only changes documentation, tests or the website therefore keeps a 24 GB
round valid, and the verdict names the measured commit in `notes`. A change
to any measured path, a commit on another branch or one missing from the
checkout fails with "does not match the measured Git comparison range".

```sh
python3 -m bench.harness.regression \
  --base bench/out/evidence/base/*/metrics.json \
  --candidate bench/out/evidence/candidate/*/metrics.json \
  --drills bench/out/evidence/drills/*/report.json \
  --out bench/out/comparison.json
```

## Export a private run for a manual CI comparison

On the trusted recording host, keep one directory per raw capture under
`base/`, `candidate/` and `drills/`. Place the timed inventory at
`inventory.json` and the fleet oracle at `manifest.json` beside these
three directories. The export replays each raw capture and ignores existing
summary files. It refuses to promote a directory of fixtures or summaries.

```sh
python3 -m bench.harness.benchmark_bundle --captures bench/out/evidence \
  --out bench/out/dispatch
```

Inspect `aggregates.json` locally before sharing. It contains query families,
aggregate timing and recovery details. Keep the local logs, bucket contents
and source inventory private. The generated `dispatch.json` is compressed
and encoded, **not encrypted**. Use the value of `evidence_bundle` as the
manual workflow input at the measured candidate ref, or at a later commit
that the rule above accepts. The export enforces a 64,000-character limit.
For larger series run the full gate locally.

When the comparison has hard failures the export exits with 2 and writes
only `comparison.json`, which lists them. It writes no `aggregates.json`
and no `dispatch.json`, so failed evidence cannot be dispatched. Captures
that cannot be replayed at all leave no output directory.

The **Benchmark evidence** workflow is a manual check, not a merge gate. It
runs only when someone dispatches it (`workflow_dispatch`) with a bundle.
No pull request, push or merge starts it, and it is not a required status
check. Whoever releases must dispatch it and read the result. Ordinary pull
requests exercise the rules of the gate with unit tests only.

The workflow checks out the candidate with full history. It recomputes the
merge base against the repository's default branch and checks all report
digests before scoring. It uploads `trailgrep-benchmark-evidence` with the
comparison for the same dispatch, and with the aggregates when there are no
hard failures. On hard failures the job fails and `comparison.json` in the
artifact lists them. A bundle that cannot be decoded produces the same file
with the kind of error. There is no dependence on a caller-supplied
artifact ID. The checksums detect changed evidence. They cannot
authenticate an untrusted recording host or operator. Only dispatch bundles
from trusted measurements.

## Reading the verdict

| Exit | Meaning | Next action |
| --- | --- | --- |
| 0 | All evidence passed. Medians and individual runs were within tolerance. | Retain the underlying logs, measurements and verdict. |
| 1 | A performance limit was exceeded. | Inspect `soft_failures` and the per-metric deltas, then repeat under the same conditions. |
| 2 | Evidence was missing, inconsistent or failed a correctness check, or the invocation was invalid. | Inspect `hard_failures` or the command usage. Correct the problem and rerun before comparing. |

Every run has equal weight. The gate takes the median of each per-run metric,
including the median of the reported p95s. It reports the signed percentage
change relative to the baseline. The default allows up to 5% degradation in the median. An individual candidate run more than twice this threshold worse than the baseline median also fails.
Use `--tolerance-percent` to tighten this threshold. Values above 5 are rejected.

| Measurement | Source | Regression |
| --- | --- | --- |
| Warm requests/s | `read.runsteady.qps` | Lower |
| Warm p95 in ms | `read.runsteady.p95_ms` | Higher |
| Ingest events/s including the failures | `write.events_s` | Lower |
| Full-batch call p95 in ms | `write.full_calls.p95_ms` | Higher |
| Post-sweep stored bytes | `storage.swept.total` | Higher |

Stored bytes include segments, auxiliary files and job state. Live chunk data,
token indexes and footers are already in the segments. The source objects are
excluded. With fixed input size, a change in stored bytes is the same relative
change in the additional storage percentage.

## What must be present

- The same workload configuration and read query families across all runs.
  Timed pressure and warm phases must each contain at least 60 seconds of work. Each phase's duration may vary by at most two seconds across runs.
  The standard benchmark also records fixed sample counts and 13 page types.
- The full 200 files, 23,892,234,520 input bytes and 19,392,070 events. Both job
  statuses must be complete. Restart must add nothing. The ID audit and the
  eventID, eventName, eventTime and errorCode audit must match the source.
- Paired writer and reader kills both before receipt and after publication
  before progress. Each must show both exit codes 137, overlapping requests,
  interrupted scans, exact reroutes and reader replacement. Interrupted internal
  RPCs can be retried. A partial or failed user search fails the entire gate.
- Zero query count, shape, ordering, completeness or monotonicity failures.
  Every run must pass before any median is reported. Mandatory drill reports
  also need successful windows, zero skipped drills, no errors or stale,
  wrong or partial results, and complete ingest, merge and sweep audits.
  The automatic paired crash plan has no quiet search phase. It must instead
  show both monitored pairs recovering, all four restart counts advancing
  once, and successful searches from both clients in each fault window.
  Each tested node must recover and be ready near shutdown. At the end of
  a standard drill every target must be running with at most three
  container restarts. The two `oom` drills are exempt from that count:
  Docker restarts the node until the drill restores its memory, five to
  nine times in the recorded rounds. The node must still end the drill
  running, with exit status 0 and not OOM-killed. A container
  traceback fails the run. The standard plan requires all phases,
  monitoring and both merge interruptions. Partial runs cannot certify the
  standard plan.
- Every writer report must be `ok` and name no error. The judge reads each
  report in `logs/writer*.log` and in `logs/again*.out`, the output of the
  writers started again after the last file. A writer restarted by a drill
  prints several reports and each one counts. Two entries in `errors` are
  expected notices and do not fail the run:
  - A lost lease: `the lease of part N was lost`, or a `_Halted: the lease
    ended before the publication checkpoint` or `... while saving the
    publication checkpoint` message, alone or after `ingest stopped at
    <file>: `. The standard plan freezes writers and cuts one off the
    network for longer than the 30-second lease, so a standard report
    normally holds at least one. The part moves to another writer and the
    audits still require every event exactly once.
  - A write that the store refused with `XMinioStorageFull (HTTP 507)`,
    only when the plan plays a `store_full` drill. Neither required plan
    does, so the gate refuses a report that counts one.

  The judge counts the notices by log in `summary.writer_lease_notices`
  and `summary.writer_store_full_notices`, which are absent when there are
  none. Any other error, a report that is not `ok`, and an error list that
  cannot be read as part of a report are counted in
  `summary.writer_error_reports` and fail the run. Reports from before this
  rule failed on any nonempty error list. Rerun `fleet_drills report` on
  the saved capture to judge it again.

The gate detects identical reports even if the revision is changed. It cannot
prove run isolation or independence from aggregate JSON, authenticate the
underlying event stream, or tell whether recovery required operator intervention.
Keep the run logs, input manifest and orchestration timeline with the evidence.

## Repeat both Docker failure plans locally

Use a clean checkout, an idle Docker host and a fresh output directory. The
input is a private local directory containing the 200 gzipped files one level
down, such as `copy-00/file.json.gz`. Set `RAW` to that directory. Keep the
independent source manifest and digests outside the test bucket. For the
reference workload, check 19,392,070 events and 23,892,234,520 expanded bytes
before starting. Reserve capacity for both the input and temporary segments.
Keep the checkout clean and unchanged until the last container exits. The
harness records the runtime image ID and any mounted native library digest,
binds the plan to a revision event and hashes the raw evidence into
`capture.json`. Retain this file when rerunning `report`. For image-only
mode the OCI label `org.opencontainers.image.revision` must identify the
measured commit. An explicit `--revision` only asserts the detected SHA.

The following Bash session builds the current checkout once. To run offline
with a matching local image, set `image` to its tag and skip the build. The library copied from the
image must match the CPU architecture of the Linux containers. The fleet
uses the checked-out Python source, the native library and its own isolated
S3 stand-in. No cloud credentials are needed.

```bash
set -euo pipefail
: "${RAW:?Set RAW to the local CloudTrail input directory}"
test -d "$RAW"
export PYTHONPATH="$PWD/src:$PWD"
mkdir -p bench/out
run=$(mktemp -d "$PWD/bench/out/run-XXXXXXXX")
id=$(basename "$run" | tr '[:upper:]' '[:lower:]')
image="trailgrep-lab:$(git rev-parse HEAD)"
git archive HEAD | docker build -t "$image" -f deploy/docker/Dockerfile -
cid=$(docker create "$image")
trap 'docker rm -v "$cid" >/dev/null' EXIT
docker cp "$cid:/opt/trailgrep/app/src/trailgrep/_native/libtrailgrep_core.so" "$run/native.so"
docker rm -v "$cid" >/dev/null
trap - EXIT
python3 -m bench.harness.fleet_drills prepare --raw "$RAW" --oracle "$run/oracle"
python3 - "$run/oracle/manifest.json" <<'PY'
import json, sys
with open(sys.argv[1]) as stream:
    reference = json.load(stream)
actual = len(reference["files"]), reference["rows"], reference["raw_bytes"]
if actual != (200, 19392070, 23892234520):
    raise SystemExit(f"Unexpected source inventory {actual}")
PY

common=(--image "$image" --raw "$RAW" --oracle "$run/oracle" --library "$run/native.so"
        --readers 3 --reader-workers 8 --writers 6 --partitions 64
        --set TRAILGREP_CHUNK_ROWS=8000 --set TRAILGREP_CHUNK_COMPRESSION=auto)
for round in 1 2; do
  python3 -m bench.harness.fleet_drills run "${common[@]}" \
    --out "$run/auto-$round" --tag "$id-auto-$round" \
    --paired-auto --phases ingest-drills,merge,sweep --merge-kills --quiet-seconds 12
  python3 -m bench.harness.fleet_drills run "${common[@]}" \
    --out "$run/standard-$round" --tag "$id-standard-$round" \
    --monitor --plan standard --quiet-seconds 30
done
printf 'Evidence directory %s\n' "$run"
```

The empty `--merge-kills` argument in the automatic plan disables merge
interruptions there. The standard plan tests two interrupted merges. In each
automatic round verify both pairs have increased restart counts, new start
times, readiness and exact results across the failure windows. Check all
three audits per round and zero work on replay. Keep the four `report.json`
files for `--drills`. The command above generates correctness evidence only.
It does not create the separate timed `metrics.json` inputs. Never use the
paced clients' request rate as the maximum warm throughput.

The [three-VM procedure](three-vm-validation.md) covers testing against
external object storage, TLS, the eight-hour soak and provider cleanup.

## Repeat a round short of memory, disk or bandwidth

The same fleet can run short of memory, of disk space or of bandwidth to the
store. These rounds are additional tests and cannot substitute for the two
required plans. A run without the flags below starts the same containers
and writes the same `plan.json` as before.

Whole-run limits are flags of `run`. `--writer-memory` (4g),
`--reader-memory` (6g), `--writer-cpus` (2) and `--reader-cpus` (4) set
what a node gets. `--store-latency-ms` and `--store-mb-per-second` (both 0)
make the S3 stand-in answer late and pass the bytes of each request
slowly. `--writer-tmp-size` and `--reader-cache-size` (unset) mount a
tmpfs of that size at the writer's `/tmp` and at the reader's cache
folder. Limits other than the defaults are written to `plan.json`, covered
by `capture.json` and repeated in the report summary.

`--plan shortage` adds four drills between a kill, a pause and a
disconnect, while the files go in and again when they are in:

| Drill | What happens | Recorded proof |
| --- | --- | --- |
| `throttle` | The store serves at a given rate and latency for `hold` seconds | A timed write of the drill, and the requests the store slowed |
| `store_full` | Every PUT answers 507 `XMinioStorageFull`; GET, HEAD, LIST and DELETE work | A refused write, a read that worked and a write accepted afterwards |
| `fill_disk` | A file fills the node's tmpfs until ENOSPC and is deleted after `hold` seconds | The ENOSPC, the bytes written and the file still that size at the end |
| `squeeze` | `docker update --memory` to a tight value, then the original limit | The limit Docker and the kernel report, and whether the node was OOM-killed |

A drill without valid proof fails the run with its reason. An OOM kill
during `squeeze` is recorded as a note. Every other rule of the judge is
unchanged: each event exactly once, no count above the truth, no failed
search and no writer error. A product failure under a shortage therefore
fails the round. The one addition is the notice described under "What must
be present": a writer that reports the 507 of a `store_full` drill and is
still `ok` completed a later pass, and the audits still require every
event exactly once. A writer that ends without getting past the refusal is
not `ok` and fails the round.

The plan is refused before any container starts when a disk it fills has
no size, when that size is not below the node's memory, or when a squeeze
is not below the node's limit. `--only` selects kinds, so a round can be
short of one thing:

```bash
short=(--monitor --plan shortage)
# memory
python3 -m bench.harness.fleet_drills run "${common[@]}" "${short[@]}" \
  --out "$run/short-memory" --tag "$id-short-memory" \
  --only squeeze,kill,pause,disconnect --writer-memory 1536m --reader-memory 2g
# bandwidth
python3 -m bench.harness.fleet_drills run "${common[@]}" "${short[@]}" \
  --out "$run/short-network" --tag "$id-short-network" \
  --only throttle,kill,pause,disconnect \
  --store-mb-per-second 8 --store-latency-ms 40
# disk
python3 -m bench.harness.fleet_drills run "${common[@]}" "${short[@]}" \
  --out "$run/short-disk" --tag "$id-short-disk" \
  --only fill_disk,store_full,kill,pause,disconnect \
  --writer-tmp-size 1g --reader-cache-size 1g \
  --set TRAILGREP_CHUNK_CACHE_BYTES=256MiB
# everything
python3 -m bench.harness.fleet_drills run "${common[@]}" "${short[@]}" \
  --out "$run/short-all" --tag "$id-short-all" \
  --writer-memory 3g --reader-memory 3g \
  --store-mb-per-second 8 --store-latency-ms 40 \
  --writer-tmp-size 768m --reader-cache-size 512m \
  --set TRAILGREP_CHUNK_CACHE_BYTES=192MiB
```

Keep these constraints in mind when choosing values:

- A tmpfs is memory of its container. What a node keeps there counts
  against its limit, also during a `squeeze`, and a restarted node gets an
  empty one.
- The store paces each request separately and answers a PUT only after the
  whole body has passed. The largest object must pass within
  `TRAILGREP_BUCKET_REQUEST_SECONDS` (60 by default), which needs about
  4 MB/s for a 170 MiB merged segment.
- A writer stops taking work while `/tmp` has less than 128 MiB plus one
  batch per worker free (192 MiB, or 256 MiB with two workers), so a writer
  disk below about 512 MiB stalls it.
- A writer caches parts of the segments it wrote under `/tmp`, up to
  `TRAILGREP_CHUNK_CACHE_BYTES` (8 GiB by default). The cache leaves
  `TRAILGREP_CHUNK_CACHE_MIN_FREE_BYTES` (256 MiB) of its disk free and gives
  room back to a writer that lacks it for a batch, so no budget has to be
  set for a small disk; the `--set` lines above are from before it did and
  are no longer needed. A round with a writer disk of 320 MiB and the
  default budget passes.
- The reader cache budget stays 2 GiB. On a smaller disk the cache turns
  over: the parts used longest ago make room for new ones.
- Only the links to the store are shaped. The image has no `tc`.

`--plan shortage-smoke` is the same set of drills with short holds for a
few files, two writers and three readers.

## Validate the soak separately

```sh
python3 -m bench.harness.soak --out bench/out/soak-8h --duration-seconds 28800
python3 -m bench.harness.soak --out bench/out/soak-8h --verify
```

Preserve both `report.json` and `samples.jsonl`. Only a completed run of at
least eight hours with sufficient windows qualifies. Allow at most 120
seconds between samples including cleanup. At eight hours at least 240
samples are required. The verifier checks the sample checksum, elapsed
wall time and cycle durations. The maximum growth budgets are 64 MiB RSS,
4 file descriptors, 2 threads, 4 MiB on disk and 4 files. The verifier replays
each sample, checks traffic totals and compares the growth verdict with the
final report. Stopping a longer job after eight hours leaves failed evidence.
The RSS check measures growth from the first idle sample and the lowest
rolling median. It also flags growth above 75% of the allowance sustained
for three full window lengths. This is a resource budget, not a leak proof.

## Reproduce storage failures with synthetic data

Run `PYTHONPATH=src python3 -m bench.harness.store_isolation` on an idle host.
This starts an S3 stand-in on a random loopback port, disables connection
reuse, closes the listener and verifies that a cold read and a write stay
pending across 20 seconds offline. With eight attempts the reader must see
one complete snapshot. A fresh reader and a deep audit must see all 100
distinct rows. The product default of five attempts can exhaust its retry
budget during this outage. For the full Docker variant, reuse the fleet
command above with a fresh output path and tag and add
`--monitor --plan store-away --set TRAILGREP_BUCKET_ATTEMPTS=8`. This is an
additional test and cannot substitute for the two required plans.

For a real disk-full test, use a local Python image, no network and a fresh
disposable 32 MiB tmpfs. It must see ENOSPC inside a writer call, refuse to
write below the disk floor, resume with 100 new rows, verify all 200 records
and write zero on replay.

```sh
docker run --rm --network none --pull never --tmpfs /tg-test-disk:rw,size=32m \
  -v "$PWD/src:/work/src:ro" -v "$PWD/bench/harness:/work/bench/harness:ro" \
  -v "$PWD/tests/ingest:/work/tests/ingest:ro" -w /work \
  -e PYTHONDONTWRITEBYTECODE=1 -e PYTHONPATH=/work/src:/work \
  --entrypoint python python:3.9-slim-bookworm -m bench.harness.disk_pressure
```
