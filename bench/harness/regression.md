# Checking full 24 GB Docker runs

Run this command at the repository root with the per-run `metrics.json` files
from the paired-failure benchmark. The paths below illustrate a directory layout.
Each file represents a separate execution from a clean starting state. Keep the
hardware, CPU and memory limits, input, image build flags and other load fixed.
Alternate base and candidate runs to reduce drift. Use three or more of each
when possible. A single run on either side is accepted with a note.

```sh
python3 -m bench.harness.regression \
  --base bench/out/base-1/metrics.json bench/out/base-2/metrics.json \
  --candidate bench/out/test-1/metrics.json bench/out/test-2/metrics.json \
  --drills bench/out/fleet-1/report.json bench/out/fleet-2/report.json \
  --out bench/out/comparison.json
```

Omit `--drills` when the separate `bench.harness.fleet_drills` suite has not run.
The output records this omission. Each optional file must be a raw `report.json`
from that suite. The paired kills in every `metrics.json` remain mandatory.
The tool reads existing evidence and writes a JSON verdict to standard output.
The optional `--out` file receives the same JSON. It includes the revisions in
input order and excludes local file names, exception text and log content.

## Reading the verdict

| Exit | Meaning | Next action |
| --- | --- | --- |
| 0 | All supplied runs passed and median changes were within tolerance. | Retain the underlying logs, measurements and verdict. |
| 1 | A performance limit was exceeded. | Inspect `soft_failures` and the per-metric deltas, then repeat under the same conditions. |
| 2 | Evidence was missing, inconsistent or failed a correctness check, or the invocation was invalid. | Inspect `hard_failures` or the command usage. Correct the problem and rerun before comparing. |

Every run has equal weight. The gate takes the median of each per-run metric,
including the median of the reported p95s. It reports the signed percentage
change relative to the baseline. The default allows exactly 5% degradation.
Use `--tolerance-percent` only when declaring a different threshold in advance.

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
  Timed pressure and warm phases must each contain at least 60 seconds of work.
  The standard benchmark also records fixed sample counts and 13 page types.
- The full 200 files, 23,892,234,520 input bytes and 19,392,070 events. Both job
  statuses must be complete. Restart must add nothing. The ID audit and the
  eventID, eventName, eventTime and errorCode audit must match the source.
- Paired writer and reader kills both before receipt and after publication
  before progress. Each must show both exit codes 137, overlapping requests,
  interrupted scans, exact reroutes and reader replacement. Interrupted internal
  RPCs can be retried. A partial or failed user search fails the entire gate.
- Zero query count, shape, ordering, completeness or monotonicity failures.
  Every run must pass before any median is reported. Supplied drill reports
  also need successful windows, zero skipped drills, no errors or stale,
  wrong or partial results, and complete ingest, merge and sweep audits.
  The automatic paired crash plan has no quiet search phase. It must instead
  show both monitored pairs recovering, all four restart counts advancing
  once, and successful searches throughout. Any logged traceback fails this
  comparison, even if the fleet harness records a successful recovery.

The gate detects identical reports even if the revision is changed. It cannot
prove run isolation or independence from aggregate JSON, authenticate the
underlying event stream, or tell whether recovery required operator intervention.
Keep the run logs, input manifest and orchestration timeline with the evidence.
