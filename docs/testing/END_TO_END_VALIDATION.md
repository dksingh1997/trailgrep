# Benchmark Trailgrep on Azure

**Start here on the personal laptop.** The laptop controls the run over SSH. VM A generates all test events on Azure. No corpus download, personal records, Docker daemon on the laptop or prior 24 GB run is required. Use the steps below in order. Stop at **Export and clean up** if the goal is benchmark numbers. The [release validation procedure](#release-validation) below is a separate checklist.

The measured path is Blob source → six writers → shared chunk index in Blob → three search readers → planner on A. You get end-to-end indexing and visibility rates, search latency and throughput by client count, per-node measurements, storage overhead and recovery evidence. Planner time includes distributed search and result checking. The measurements exclude a browser, public API gateway, connector polling and alert delivery. Report those separately if you measure them.

## 1. Choose the rounds

Use the same three hosts, SKU, region, zones, disk type and Blob settings throughout a comparison. Each row uses a **new run ID** and empty prefixes. Do not run other tests at the same time.

| Order | Data generated on A | Run | What to keep |
|---|---:|---|---|
| 1 | 1 GB | Smoke, 1 and 5 clients | Prove the deployment, credentials and audits work before spending more |
| 2 | 100 GB | Normal, then repeat twice | Baseline throughput, latencies at 1/5/10/25/50/100 clients and additional storage |
| 3 | 250 GB, then 500 GB | Optional normal rounds | Locate the first size where latency, resource pressure or throughput changes materially |
| 4 | 1 TB | Normal, then repeat twice if budget allows | Compare against 100 GB on the same hardware. Record single runs as preliminary |
| 5 | 100 GB or 1 TB | Separate failure round | Lose one reader and two writers on B, then C. Check automatic restart, ongoing queries and exact recovery |
| 6 | 100 GB | Separate eight-hour mixed run | Continue adding data **during** searches. Check sustained read and visible write progress |

**What the sizes mean.** `--gb 100` targets 100,000,000,000 expanded bytes and `--gb 1000` targets one decimal TB. The generator finishes the last record. Measure actual expanded and gzip sizes. The deterministic [scale generator](../../bench/harness/scale_data.py) creates fictional security events, wraps each in a unique ordinal, group and timestamp, and writes gzip JSONL shards. Identical seed, size, shard limit and generator version should produce the same source. Compare manifest digests. These results are a new workload, separate from the historical CloudTrail performance gate.

### Disk and cost planning

- Choose three private Ubuntu 24.04 x86-64 VMs in one region. Start with **16 vCPUs and 64 GiB RAM each**. A also runs the planner and generator. Keep at least 100 GiB free on B and C. Confirm quota for 48 vCPUs, the requested VM family and availability zones.
- On A, mount a dedicated persistent SSD at `/srv/tg-lab` **before bootstrap**. Plan for compressed shards, 32 bytes of reference hashes per event, one bit per event for audit scratch, Docker layers, logs and headroom. A conservative starting choice is 256 GiB for the 100 GB trial and 2 TiB for the 1 TB trial. Resize based on the 1 GB pilot. If retaining multiple datasets, budget their sum. Never rely on an ephemeral disk for the only copy of the reference.
- Blob holds another compressed source copy, the index, checkpoints and temporary compaction versions. Allow extra room for overlapping old and new segments, versioning and soft deletes. Each audit can reread the whole dataset. Budget time, requests, SSDs, VMs and any inter-zone traffic. Set an Azure budget alert and a teardown reminder. Do not infer a bill from index size alone.

## 2. Prepare the personal laptop and Azure lab

1. Check out the **merged revision containing this page and the scale modules**. No branch name is hardcoded. Install Git, Bash, Python 3.10+, Azure CLI, OpenSSL 3, SSH and rsync on the workstation. Use a private Bash session. Run the following from the repository root.

```bash
set -euo pipefail
set +x
umask 077
ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT"
test -z "$(git status --porcelain)"
CANDIDATE=$(git rev-parse HEAD)
test -f bench/harness/scale_vm.py
python3 -m bench.harness.scale_vm --help
RESULTS=$(mktemp -d "$HOME/trailgrep-results.XXXXXXXX")
printf 'Revision %s\nKeep the results path %s\n' "$CANDIDATE" "$RESULTS"
```

2. Follow steps 1 through 3 of [Workstation and Azure Portal](#workstation-and-azure-portal) below, including the linked [Azure Portal provisioning instructions](../../bench/harness/three-vm-validation.md#azure-vms-and-azure-blob-storage). Select your subscription, create an isolated resource group, private VNet, storage account and private container. Reserve the three IPs. Set up a VPN or bastion and outbound HTTPS. Never expose ports 8291 through 8293 publicly.
3. Continue with steps 4 and 5 of that section. Complete [Ubuntu bootstrap](../../bench/harness/three-vm-validation.md#bootstrap-the-three-ubuntu-hosts), including Docker Engine, Buildx, SSH aliases `tg-a`, `tg-b` and `tg-c` and host-key verification. A must also reach B and C using those aliases. [Build once and copy the same image](../../bench/harness/three-vm-validation.md#3-build-once-and-distribute-the-exact-same-revision) to all three. Do this once per revision. Record all image IDs.
4. Follow step 6 of that section, including the protected directory, [Azure storage credential](../../bench/harness/three-vm-validation.md#azure-vms-and-azure-blob-storage), file checks and return to `$ROOT`. Stop before **Hand off to A, B and C**. Account for generation, ingest, the load sweep, deep verification and compaction when choosing expiry. The example uses 16 hours. Choose sufficient time before starting, within the issuer's permitted lifetime. A larger run may exceed the example. Running containers do not reload changed environment files.
5. Follow [trust, run ID and permissions](../../bench/harness/three-vm-validation.md#4-configure-mutual-trust-credentials-and-evidence-directories). Replace `STORAGE_FILE` with `"$PRIVATE/storage.env"`, `STORE` with `"az://$CONTAINER"` and the sample IPs with the actual three addresses. Save `RUN`. Verify the certificates and all three storage probes, each with one winner from four conditional writes. **Stop the linked procedure here.** Skip its 24 GB staging and fleet commands. Return to this section for the scale-specific commands.

For subsequent rounds, stop and remove the previous scale containers first. Reuse the three VMs and matching images. Renew the SAS when necessary. Repeat step 5 above with a fresh `RUN`, keeping any previous evidence. The scale commands use `<container>/<RUN>/scale/raw` and `<container>/<RUN>/scale/index`. Do not mix the two harnesses.

## 3. Generate data on VM A

SSH to `tg-a`. Use a persistent shell such as tmux for long generation, indexing and verification runs. On a fresh Ubuntu host install it with `sudo apt-get install -y tmux` if needed. Run this setup in **each shell on A**, including after reconnecting. Set it up again after changing the run ID.

```bash
set -euo pipefail
set +x
cd /opt/tg-lab/current
RUN=$(python3 -c 'import json; print(json.load(open("/srv/tg-lab/lab.json"))["run"])')
E="/srv/tg-lab/$RUN"
test -d "$E"
df -h "$E" /var/lib/docker
printf 'Working on %s\n' "$RUN"
scale_a() { python3 -m bench.harness.scale_vm "$@"; }
scale_remote() {
  case "$1" in b|c) ;; *) return 2 ;; esac
  case "$2" in probe|start|inspect|stop-writers|stop-reader|remove) ;; *) return 2 ;; esac
  ssh -o BatchMode=yes -o StrictHostKeyChecking=yes "tg-$1" \
    "cd /opt/tg-lab/current && python3 -m bench.harness.scale_vm $2"
}
scale_all() {
  scale_a "$1"
  scale_remote b "$1"
  scale_remote c "$1"
}
scale_all probe
```

Choose **one** generation command per run. Run the 1 GB pilot first. Do not paste all the sizes into the same deployment. Generation runs inside the pinned image without credentials or network access.

```bash
# 1 GB smoke test
scale_a prepare --gb 1 --seed 42 --file-mb 32 --workers 4
```

```bash
# 100 GB baseline, failure or eight-hour trial
scale_a prepare --gb 100 --seed 42 --file-mb 32 --workers 4
```

```bash
# 1 TB trial on a new run ID
scale_a prepare --gb 1000 --seed 42 --file-mb 32 --workers 4
```

For the intermediate volumes substitute `--gb 250` or `--gb 500`. Four processes generate files in parallel. The maximum shard size is 32 decimal MB here. A different shard limit changes object counts and request costs. An existing `dataset` directory is refused. Never fix a failed run by mixing files from different attempts.

Inspect the reference on A without printing event contents. Record the output. Use the pilot ratio of gzip to expanded bytes to estimate the larger run's disk requirement. Never copy the dataset to the laptop.

```bash
sudo python3 - "$E/dataset" <<'PY'
import hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
body = (root / "manifest.json").read_bytes()
m = json.loads(body)
sha = hashlib.sha256(body).hexdigest()
if sha != (root / "manifest.sha256").read_text().strip():
    raise SystemExit("Reference digest mismatch")
if (root / "hashes.bin").stat().st_size != 32 * m["rows"]:
    raise SystemExit("Incomplete row fingerprints")
print({k: m[k] for k in ("origin", "rows", "target_bytes", "raw_bytes", "gzip_bytes")})
print("shards", len(m["files"]), "manifest_sha256", sha)
PY
```

**Optional authorized input.** To benchmark another schema, use a separate run with only authorized, de-identified JSON, JSONL, NDJSON or CloudTrail `Records` files, optionally gzipped. Stage a dedicated folder at `/srv/tg-lab/input` readable and traversable by UID 10001. Use `scale_a prepare --input --file-mb 32` instead of `--gb`. The importer preserves original fields under `payload` and supplies benchmark identities, groups and times. It does **not** redact personal information. The normalized size is the benchmark denominator. Explicitly add `--allow-external-upload` to both `drive` and `finish` only when the data is cleared for the cloud. For synthetic runs omit that flag.

## 4. Start indexing and measure concurrent search

On A start a reader with eight scan workers and two single-worker writers on **each** VM. The writers watch the empty Blob prefix. They use 8,000-row chunks, auto compression, 16,000-event batches, 64 partitions and 30-second leases. Confirm nine running containers. Wait for readiness. A failed readiness check requires inspection of credentials, certificates, routing and containers.

```bash
scale_all start
scale_all inspect
```

Run **one** of the following commands in the persistent A session. All upload, query and observation work runs inside the VM lab.

Keep the same query budget for a comparison. Each search has a 120-second budget by default. `drive --timeout` sets the extra time for ingest and visibility beyond any pacing interval. It does not extend individual queries. If a large query times out, keep the failed run. For a separate diagnostic run, append `--query-timeout 600` to the drive command on a new run ID. Record `query_timeout_s` from `run.json` with the results. A longer budget can extend the end of a phase while outstanding requests finish.

```bash
# Short pilot only
scale_a drive --seconds 15 --clients 1,5 --mixed-clients 2 --timeout 1800
```

```bash
# 100 GB, 250 GB, 500 GB or 1 TB normal trial
scale_a drive --seconds 120 --clients 1,5,10,25,50,100 --mixed-clients 2 --timeout 43200
```

```bash
# Separate paired-crash trial. Use the second shell instructions in step 5.
scale_a drive --seconds 120 --clients 1,5,10,25,50,100 --mixed-clients 2 \
  --targets bc --timeout 43200
```

```bash
# Separate 100 GB mixed soak. Keep this run out of throughput comparisons.
scale_a drive --duration-seconds 28800 --seconds 60 --clients 1,5,10,25,50,100 \
  --mixed-clients 2 --timeout 43200
```

The controller publishes one shard, waits for its exact visible count, starts the mixed clients and feeds the remaining shards. An unpaced trial uses up to four concurrent upload and readback tasks. The eight-hour mode spaces publication over 28,800 seconds. It requires enough shards for at least one scheduled release per minute and checks for gaps over 120 seconds in successful reads or newly visible rows. Use the native resource soak separately for process growth. A slow feed or undersized client host can limit measured throughput.

After all events are searchable, the controller times one group-by on a new planner, then runs the requested concurrency levels in order. Clients rotate total count, filtered count and grouped counts. The static phase checks exact expected groups. Mixed traffic checks monotonic results and upper bounds while files can commit out of order. An overload rejection, partial answer or incorrect count fails the phase. Keep the failing load level. Do not delete it from the comparison.

In a second A shell, repeat the shell setup in step 3 **without rerunning the probe**. Review progress with:

```bash
scale_a status
tail -n 1 "$E/trial/mixed.jsonl"
tail -n 1 "$E/trial/nodes.jsonl"
```

## 5. Inject failures only in the planned crash round

While the first shell is driving the fleet with `--targets bc`, wait for the mixed log to show successful queries, positive visible rows and an unfinished backlog. On A in the second shell:

```bash
scale_a fault --target b
scale_all inspect
```

Wait for all roles to become ready and confirm that writes and queries continue. While there is still pending work, run:

```bash
scale_a fault --target c
scale_all inspect
```

Each command checks the lab identity and workload, signals the verified application processes on one VM, and waits for Docker to restart the reader and both writers. Never manually restart a failed role to make this test pass. Retain the two fault markers. A missed fault, an ambiguous SSH outcome or missing successful search in the observed window leaves the round incomplete. Use a fresh run to repeat. These faults do not simulate an Azure host repair.

## 6. Verify completion and measure index overhead

Wait for `drive` to finish. Its interim `awaiting_audit` stage intentionally has `passed=false`. On A, stop writers on all three hosts and verify that no leases remain held. Then run the final checks.

```bash
scale_all stop-writers
scale_a status
scale_a finish --timeout 43200
```

Require `stage=complete` and `passed=true`. Finish checks every original shard against Blob, requires zero work on replay, runs deep verification, compares every normalized record, compacts the index, then repeats verification and the independent row audit. It uses a disk-backed identity bitmap plus source-ordinal and SHA-256 comparisons. Missing, extra, duplicated or changed records fail the run. Keep failed and partial directories for diagnosis. Check disk before the audit. Counting a billion rows can take substantial time.

### Read the measurements

| Number | Where it comes from | Interpretation |
|---|---|---|
| Ingest events/s and expanded MB/s | `write.events_s` and `write.raw_MB_s` | Wall time from first publication attempt to the complete visible total. Includes upload and verification delays. Not a pure writer capacity limit. |
| Writer rate and batch latency | `telemetry.peak_commit_events_s` and `batch_p50_upper_ms`, `batch_p95_upper_ms`, `batch_p99_upper_ms` | Peak across sampled writer counters and histogram upper bounds. Missing buckets are unavailable. A batch is not an event. |
| Visibility delay | `write.progress.visibility_after_feed_s` | Time from the last verified upload until a client observes the entire count, including polling uncertainty. |
| Read throughput and latency | `phases` grouped by concurrency | Successful queries per elapsed second, p50/p95/p99 in ms, errors, partial and wrong results. Cold means a new planner. The readers may retain warm caches. |
| Index overhead | `after.live` and `after.inventory.bytes` | Live chunk, token-index and footer sizes plus total current prefix bytes including checkpoints. The prefix already contains segments. Compare percent of expanded and gzip input. Old segments can remain until sweep. |
| Node pressure and cost | `telemetry.nodes`, `nodes.jsonl` and storage request deltas | Compare CPU relative to quota, working set, queues, counters, missing scrapes and resource limits. Counter resets and gaps can undercount requests. Use Azure Monitor and Cost Management for billable totals. |
| Recovery | `faults` and the query samples | Restart and readiness times, successful searches during failures and final exact audit. Recovery time includes SSH and polling. |

## 7. Export and clean up

From the **workstation**, use the original `RESULTS` directory. Export only summary and measurement files. The application data, generated shards, hashes, credentials and private keys stay off the laptop.

```bash
cd "$ROOT"
RUN=$(ssh tg-a 'cat /srv/tg-lab/lab.json' | python3 -c 'import json,sys; print(json.load(sys.stdin)["run"])')
[[ "$RUN" =~ ^tg-[a-z0-9-]{6,40}$ ]]
mkdir "$RESULTS/$RUN"
for item in run.json mixed.jsonl nodes.jsonl; do
  scp "tg-a:/srv/tg-lab/$RUN/trial/$item" "$RESULTS/$RUN/"
done
test -s "$RESULTS/$RUN/run.json"
```

For an aborted round copy only available evidence and record the failed step. Once the files are secure, return to A and run `scale_all stop-reader` followed by `scale_all remove`. For an interrupted run stop any remaining writers first. Removal is limited to the scale lab's stopped, labeled containers. Check storage before another round. After evidence review remove only the completed run's disposable source and index prefix and VM scratch directory. Keep a reference archive on protected storage if a rerun requires the exact input. Do not delete other runs or shared resources.

Repeat steps 2.5 through 7 for each volume, with a fresh run configuration each time. Once all summaries have been exported, run this on the laptop at the **same revision**:

```bash
python3 -m bench.harness.scale_report "$RESULTS"/*/run.json --out "$RESULTS/comparison.md"
```

The [reporter](../../bench/harness/scale_report.py) sorts by actual volume, shows each run and concurrency, and excludes incomplete or failed attempts from performance tables. Exit 0 means every supplied run passed. Exit 1 preserves a report containing failed or incomplete runs. Exit 2 means invalid inputs or an existing output file. Use a new filename on each invocation. For estimates, optionally supply `--prices rates.json` with numeric `per_gb_month` and `per_10000` costs keyed by `get`, `head`, `list`, `put`, `delete` and `other` in the same currency for your region and tier. Missing rates or traffic suppress estimates. Use actual Azure transaction totals for billing.

Compare medians of at least three runs per size for the same revision and settings. Never average paced, unpaced and crash results together. Report the highest sustainable client count meeting the latency target with zero incomplete responses. Note any missing volume or skipped failure round. This is separate from the fixed 24 GB release regression verdict.

After the last round follow [Azure teardown](../../bench/harness/three-vm-validation.md#stop-the-fleet-and-remove-only-lab-resources) for credentials and cloud resources. The containers have already been removed using the scale commands. Verify that disks, endpoints, retained Blob versions, network resources and VMs no longer accrue unexpected charges.

## Release validation

The remaining steps are for a separate, full release review of the single-tenant built-in engine. They are optional for the Azure benchmark above.

This is a procedure. For actual results, read the signed-off report for the revision under test. The [historical results](../../bench/results/single-tenant-p0-validation.md) describe earlier local runs.

## Run order

| Step | Where | Finish with |
|---|---|---|
| [1. Freeze the inputs](#1-freeze-the-inputs) | Workstation | Candidate and baseline SHAs, private evidence directory, 54 empty verdicts |
| [2. Run the suites](#2-run-the-suites) | Clean Linux runner | Python, Node, Rust, integration and alert tests |
| [3. Prove ingest and search](#3-prove-ingest-and-search) | Workstation | Three known events, exact groups, zero replay |
| [4. Exercise the application](#4-exercise-the-application) | Loopback server and browser | Sign-in, access boundaries, real push, rule, notification, case and page checks |
| [5. Rehearse recovery](#5-rehearse-recovery) | Disposable local data | Restored user, case and search, verified handover |
| [6. Prepare the corpus](#6-prepare-the-corpus) | Workstation | 200 checked files and a separate reference inventory |
| [7. Break the local fleet](#7-break-the-local-fleet) | Idle Docker host | Two paired and two standard runs, shortage and storage drills |
| [8. Deploy on Azure](#8-deploy-on-azure) | Workstation and VMs A, B, C | Three storage probes, nine healthy nodes, two clients |
| [9. Test failures on Azure](#9-test-failures-on-azure) | VM A controls B and C | Independent checks before and after compaction and sweep |
| [10. Monitor and soak](#10-monitor-and-soak) | Azure, separate runs | Delivered alert, eight-hour native soak and eight-hour distributed hold |
| [11. Compare with main](#11-compare-with-main) | Identical idle hardware | Matched measurements and regression verdict |
| [12. Review all 54 controls](#12-review-all-54-controls) | Evidence directory | One decision and evidence reference per control |
| [13. Report and clean up](#13-report-and-clean-up) | Workstation and Azure | Scope, failures, remaining costs and release decision |

**How to use this page.** Read the inputs below first. Open the linked command blocks at the step indicated. Keep one Bash session per named machine where a step defines shell variables. Run one fault at a time. If a command fails, save the exit code and first relevant error privately. Mark dependent checks blocked. Continue independent checks and always perform cleanup. A retry gets a new run ID and retains the earlier failure.

## 1. Freeze the inputs

Use a fresh, complete Git checkout with the candidate checked out and the intended main branch available locally. A local branch works without pushing. Use Bash, Git, OpenSSL 3, curl, Python 3.12 with venv, Node 22, a Rust toolchain with Cargo, Docker Engine with Buildx, SSH and rsync. Use an isolated test account and a clean shell with no inherited product or cloud credentials. Do not print the environment.

Before booking Azure time, confirm these inputs.

- An authorized Azure subscription, a spending limit and a teardown owner. Choose an end time that allows for both eight-hour runs, multiple fresh rounds and cleanup. Stop allocating resources when the budget runs out.
- An authorized **cloud** copy of the reference input from [step 6](#6-prepare-the-corpus). With only the local download, run the local checks and Azure preflight. Leave the Azure 24 GB result blocked.
- A test-only notification destination you can inspect, plus any connector sandboxes you intend to certify. Never send an alert to a real on-call rotation.
- For the official timed comparison, the trusted controller and independent inventory described in [step 11](#11-compare-with-main). They are separate inputs. Missing timing evidence does not prevent correctness testing.
- Record which optional engines and integrations are in scope. Reserve a separate S3-compatible endpoint for P0 52 if claiming all 54 controls. Azure Blob tests cover Azure only.

From the repository root, choose the main ref that matches your review. Check its date and SHA against the intended release target. Use a full checkout with history for the comparison.

```bash
set -euo pipefail
set +x
umask 077
ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT"
test -z "$(git status --porcelain)"
if git rev-parse --verify --quiet refs/remotes/origin/main >/dev/null; then
  MAIN_REF=origin/main
else
  MAIN_REF=main
fi
CANDIDATE=$(git rev-parse HEAD)
BASE=$(git merge-base "$MAIN_REF" "$CANDIDATE")
LAB=$(mktemp -d "$HOME/tg-validation.XXXXXXXX")
OUT="$LAB/evidence"
mkdir "$OUT"
export ROOT LAB OUT CANDIDATE BASE MAIN_REF
printf 'candidate=%s\nmain_ref=%s\nmain=%s\nbaseline=%s\n' \
  "$CANDIDATE" "$MAIN_REF" "$(git rev-parse "$MAIN_REF")" "$BASE" | tee "$OUT/revisions.txt"
printf 'Keep this private working directory for the run: %s\n' "$LAB"
python3 - "$OUT/p0.csv" <<'PY'
import csv, pathlib, re, sys
doc = pathlib.Path("bench/results/single-tenant-p0-checklist.md").read_text()
items = re.findall(r"^\| (\d\d) \| ([^|]+) \|", doc, re.M)
if [k for k, _ in items] != [f"{i:02}" for i in range(1, 55)]:
    raise SystemExit("Review the checklist numbering before proceeding")
with open(sys.argv[1], "x", newline="") as f:
    w = csv.writer(f)
    w.writerow(["id", "control", "status", "evidence", "notes"])
    w.writerows([k, title.strip(), "NOT_RUN", "", ""] for k, title in items)
PY
```

Save the private directory path for reconnecting. Keep secrets, raw events and archives outside `OUT`. Treat even test logs as private until reviewed. If `BASE` equals `CANDIDATE` there is no two-revision comparison. Never replace a missing baseline with an unrelated fast or slow run.

## 2. Run the suites

Run from `ROOT`. On Ubuntu, install the Python venv and build tools if absent. Use the [CI workflow](../../.github/workflows/ci.yml) as the version matrix. Run the Python-only tests before building the native library in a clean checkout. Keep every log, including skip reasons.

```bash
python3.12 -m venv "$LAB/venv"
source "$LAB/venv/bin/activate"
python -m pip install 'pyyaml>=6' 'pytest>=7'
export PYTHONPATH="$ROOT/src:$ROOT"
python --version
node --version
cargo --version
docker version
docker buildx version
python -m pytest tests -m 'not integration' --ignore tests/web -o addopts='' -q -ra \
  | tee "$OUT/python312.log"
node --test tests/web/*.test.mjs | tee "$OUT/web.log"
node --test tests/site/*.test.js | tee "$OUT/site.log"
python -m pytest tests/web -o addopts='' -q -ra | tee "$OUT/web-python.log"
native/build.sh --test 2>&1 | tee "$OUT/native.log"
python -m pytest tests/engine tests/query -m 'not integration' -o addopts='' -q -ra \
  | tee "$OUT/native-engine.log"
TRAILGREP_ENGINE=chunk TRAILGREP_ENGINE_URL="$LAB/integration-chunks" \
  python -m pytest tests -m integration -o addopts='' -q -ra | tee "$OUT/integration.log"
```

Repeat the first pytest command in a clean Python 3.9 environment with the same two packages and no compiled library. Write `python39.log`. If claiming full CI parity, also run the **Live tests against Quickwit** job from the workflow in isolation. It starts a dedicated loopback node. Confirm the integration job actually points at it. Keep that verdict separate from the built-in engine.

Run the [monitoring workflow](../../.github/workflows/monitoring.yml) locally. The writable temporary filesystem is intentional.

```bash
(
  cd deploy/monitoring
  check_prometheus() {
    docker run --rm --network none --read-only --tmpfs /tmp \
      -v "$PWD:/rules:ro" -w /rules --entrypoint /bin/promtool prom/prometheus:v2.55.1 "$@"
  }
  check_prometheus check config --syntax-only prometheus.yml
  check_prometheus check rules trailgrep.rules.yml canary.rules.yml
  check_prometheus test rules alerts.test.yml
) 2>&1 | tee "$OUT/promtool.log"
```

Require zero failed tests and no unexpected skips. An empty selection, missing native reader, skipped integration suite or missing Docker daemon leaves the corresponding check incomplete. Resolve the prerequisite and rerun that job before claiming coverage.

## 3. Prove ingest and search

Use the active venv and a fresh data directory. The bootstrap key is needed once in the browser. Read it only from the private file when prompted. Keep the encryption key available for the restore check.

```bash
unset TRAILGREP_API_URL TRAILGREP_API_KEY TRAILGREP_ENGINE_URL
export TRAILGREP_DATA_DIR="$LAB/app" TRAILGREP_ENGINE=chunk
export TRAILGREP_OBJSTORE_URL="file://$TRAILGREP_DATA_DIR/objects"
openssl rand -hex 32 > "$LAB/encryption-key"
printf 'tgk_%s\n' "$(openssl rand -hex 16)" > "$LAB/bootstrap-key"
export TRAILGREP_SECRET_KEY="$(cat "$LAB/encryption-key")"
export TRAILGREP_ADMIN_API_KEY="$(cat "$LAB/bootstrap-key")"
python -m trailgrep doctor
python -m trailgrep demo --size 1MB
mkdir "$LAB/input"
python3 - "$LAB/input/check.json" <<'PY'
import datetime as dt, json, sys, uuid
stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
records = [dict(eventTime=stamp, eventID=str(uuid.uuid4()), eventVersion="1.08",
                eventSource="iam.amazonaws.com", eventName=name, awsRegion="us-east-1",
                recipientAccountId="111122223333", sourceIPAddress="192.0.2.8",
                userIdentity=dict(type="IAMUser", userName="lab-check"))
           for name in ("ListUsers", "ListUsers", "ListRoles")]
with open(sys.argv[1], "x") as f:
    json.dump({"Records": records}, f)
PY
python -m trailgrep ingest "$LAB/input" --source aws:cloudtrail --index labcheck --all-files
python -m trailgrep ingest "$LAB/input" --source aws:cloudtrail --index labcheck --all-files
python -m trailgrep query '_index=labcheck | stats count() as n by eventName | sort -n' --start=-1h --json \
  > "$OUT/groups.json"
python - "$OUT/groups.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
m = r["meta"]
if (r["rows"] != [["ListUsers", 2], ["ListRoles", 1]] or m["matched"] != 3
        or not m["exact"] or m["partial"] or m["approximate"]):
    raise SystemExit("Unexpected or incomplete canary result")
print("Three events, two groups, exact answer")
PY
```

Expect one file and three new events on the first ingest and no new work on the second. The generated demo populates other indexes. Its counts can vary. If the check is delayed, use an absolute time window covering the fixture throughout the run. Keep `labcheck` separate from the 24 GB fleet.

## 4. Exercise the application

### Start a lab rule and the API

Install one rule without pruning existing rules. Expect two rule tests to pass. The sink named here is created by the next HTTP check and writes only to the lab's local object directory.

```bash
mkdir "$LAB/lab-rules"
cat > "$LAB/lab-rules/lab.yaml" <<'YAML'
id: lab.denied
name: Lab denied event
description: Catch the denied action in the push check.
severity: medium
status: active
query: _type=custom:json action=lab-deny
window: 5m
every: 1m
group_by: [action]
dedup: 1h
sinks: [lab-archive]
alert:
  title: Lab denial
tests:
  - name: matching event
    now: '2026-01-01T00:02:00Z'
    events:
      - {_time: '2026-01-01T00:01:00Z', _type: 'custom:json', action: lab-deny}
    expect: {alerts: 1}
  - name: other action
    now: '2026-01-01T00:02:00Z'
    events:
      - {_time: '2026-01-01T00:01:00Z', _type: 'custom:json', action: lab-ok}
    expect: {alerts: 0}
YAML
python -m trailgrep rules validate "$LAB/lab-rules"
python -m trailgrep rules test "$LAB/lab-rules"
python -m trailgrep rules sync "$LAB/lab-rules" --no-prune
python -m trailgrep serve --listen 127.0.0.1:8280 > "$LAB/server.log" 2>&1 &
APP_PID=$!
APP=http://127.0.0.1:8280
for attempt in {1..30}; do
  kill -0 "$APP_PID"
  if curl --noproxy '*' -fs "$APP/healthz" >/dev/null; then break; fi
  sleep 1
done
kill -0 "$APP_PID"
curl --noproxy '*' -fsS "$APP/healthz"
curl --noproxy '*' -fsS "$APP/v1/auth/status"
test "$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' "$APP/v1/me")" = 401
```

Start with a free port and a private browser window. If using a remote test runner, forward port 8280 over SSH to loopback. Keep `APP_PID` in this session. If you interrupt the test, stop only the process you started.

1. Open [first sign-in](http://127.0.0.1:8280/#/setup). Confirm `setup_required` was true. Enter a display name, an address such as `owner@example.test`, a fresh strong password twice and the key in `$LAB/bootstrap-key`. Skip a second demo load. There is no shared default login.
2. Refresh `/v1/auth/status`. Require `setup_required=false`. Reopening setup must not allow another first administrator. Sign out, check a wrong password fails, then sign in again.
3. Search for `_index=labcheck | stats count() as n by eventName | sort -n` over the fixture's time range. Compare with `groups.json`. Open a result from `_index=labcheck`, inspect its fields, save the search, reload and reopen it.

### Send a real HTTP request

Run once on this fresh lab. This [push connector](../site/ingestion/http-push.md) uses a one-time receiver token held in memory. Keep the target on loopback. The response to connection creation contains credentials, so the check prints only counts.

```bash
python - <<'PY'
import datetime, http.client, json, os, time, urllib.parse
def post(path, key, body, expected=200):
    conn = http.client.HTTPConnection("127.0.0.1", 8280, timeout=10)
    mime = "application/x-ndjson" if isinstance(body, bytes) else "application/json"
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    conn.request("POST", path, data, {"Authorization": "Bearer " + key, "Content-Type": mime})
    r = conn.getresponse()
    raw = r.read()
    conn.close()
    if r.status != expected:
        raise SystemExit(f"Unexpected HTTP {r.status} for {path.split('/')[2]}")
    return json.loads(raw)
key = os.environ["TRAILGREP_ADMIN_API_KEY"]
post("/v1/sinks", key, dict(name="lab-archive", type="objstore", config={"prefix":"lab-alerts"}), 201)
connection = post("/v1/connections", key,
    dict(name="Lab audit", index="lab-audit", method="push", source_type="custom:json"), 201)
receiver = connection["receiver"]
path = urllib.parse.urlsplit(receiver["url"]).path
if not path.startswith("/v1/collect/http/"):
    raise SystemExit("Unexpected receiver path")
stamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
lines = [json.dumps({"@timestamp": stamp, "action": a}) for a in ("lab-ok", "lab-deny")]
result = post(path, receiver["token"], ("\n".join(lines) + "\ninvalid\n").encode())
if [result[k] for k in ("received", "accepted", "rejected")] != [3, 2, 1]:
    raise SystemExit("Unexpected receiver counts")
q = "_index=lab-audit | stats count() as events by action"
until = time.monotonic() + 60
while time.monotonic() < until:
    answer = post("/v1/query", key, dict(query=q, start="-15m", end="now"))
    meta = answer["meta"]
    if meta["partial"] or meta["approximate"]:
        raise SystemExit("Incomplete result")
    if sorted(answer["rows"]) == [["lab-deny", 1], ["lab-ok", 1]] and meta["exact"]:
        print("Received 3, accepted 2, rejected 1, found both actions once")
        break
    time.sleep(2)
else:
    raise SystemExit("Push data missing or duplicated after 60 seconds")
PY
```

If creation succeeded and a later step failed, inspect **Connections → Lab audit** before retrying. A new POST can create another destination or ingest duplicates. Start again with a new lab if you lost the one-time token.

### Follow one event to a case

1. Within three minutes, check **Detections → Lab denied event** and **Alerts**. Require one open `lab.denied` alert for `lab-deny` and none for `lab-ok`. Wait another evaluation period. There should still be one alert. If absent, check the worker log, source timestamp, index, rule state and last evaluation.
2. Check **Settings → Alert destinations → lab-archive**. Inspect the [object sink](../site/detections/sinks/objstore.md) output under `$TRAILGREP_DATA_DIR/objects/lab-alerts` privately. Match the rule and alert identity. A click on **Send test alert** exercises a different path. For a real external destination, repeat in an authorized sandbox with that destination named in the rule, check actual receipt and test recovery. Keep tokens and message contents out of the report.
3. Open the alert, choose **Add to case**, create a case, add a unique note and refresh. Follow the link back to the alert. Record the case ID and confirm an audit entry. Save the case for step 5.
4. Create a user with the built-in reader role. In a separate browser profile, verify search and case read work. User management and editing case notes must be denied. Confirm the API enforces the denial, including `GET /v1/users` returning 403 as the reader. A missing button alone proves little. Test a restricted index grant separately if used. An unrestricted reader is not a restricted-index test.
5. For each additional connector claimed, use its own test account. Record the method, event ID, source count and parsed fields. Send a new event, interrupt one poll or stream, resume, check the checkpoint and search for duplicates. Remove access and verify a visible error. Record mock, local and live-provider results separately. The [connections tests](../../tests/connections/) include file, pull, push and stream fixtures.

### Walk every browser route

Generate the inventory from this checkout. Check it against the [route definitions](../../web/routes.js) if the router changes.

```bash
sed -n '/^export const ROUTES = /,$p' web/routes.js |
  sed -n 's/.*{ path: "\([^"]*\)".*/\1/p' > "$OUT/routes.txt"
test -s "$OUT/routes.txt"
wc -l "$OUT/routes.txt"
```

For every path, record role, actual URL **without secrets**, viewport, action, outcome and evidence. Open `/#` plus the route. Follow links from real records for `:id`, `:name` and entity parameters. Test a desktop and a narrow mobile viewport. Look for clipped tables, invisible focus, unreadable dark mode, broken back navigation, console exceptions and unhandled API failures. A page that could not be opened stays unverified.

| Area | Minimum interaction |
|---|---|
| Home, search, entities, library | Compare counts and time filters. Open details and return. Try a zero-result search and an invalid query. |
| Alerts, cases, playbooks | Check the case above. Create and edit a no-side-effect lab playbook, then inspect its test run and history. |
| Detections and connections | Inspect the live rule, test a draft and inspect the push connection. Exercise an invalid configuration without saving it. |
| Dashboards, compliance and reports | Open a dashboard, save a lab edit, reload, compare a widget with its query and preview a report without external delivery. |
| Account and settings | Check users, roles, service accounts, keys, SSO, sinks, indexes, usage, SLA, risk, secrets, audit, health and AI. Create and revoke a disposable key. After revocation its request must fail. Never enable an external integration merely to render a page. |
| Signed-out and restricted views | Sign out and reload a saved link. Test an expired session, a forbidden URL and missing records. Exercise setup only on a new store. |

For the public site, run the Node site suite in step 2 and build with `python site/build.py --out "$LAB/site"` using the [site builder](../../site/build.py) if shipping the website. Record landing page, guide navigation, search, links and responsive layout separately from the authenticated console.

## 5. Rehearse recovery

First stop this lab's server and wait for it to exit. Record the time. The archive holds databases. The index, source material, lookup files and encryption key need their own protection. See [backup and restore](../site/operations/backup-and-restore.md).

```bash
kill -TERM "$APP_PID"
wait "$APP_PID" || test "$?" -eq 143
unset TRAILGREP_API_URL TRAILGREP_ENGINE_URL
python -m trailgrep backup "$LAB/meta.tar.gz"
python -m trailgrep restore "$LAB/meta.tar.gz" --check
test ! -e "$LAB/recovered"
python -m trailgrep --data-dir "$LAB/recovered" restore "$LAB/meta.tar.gz"
export TRAILGREP_OBJSTORE_URL="file://$LAB/recovered/objects"
cp -R "$TRAILGREP_DATA_DIR/chunks" "$LAB/recovered/"
if test -d "$TRAILGREP_DATA_DIR/objects"; then
  cp -R "$TRAILGREP_DATA_DIR/objects" "$LAB/recovered/"
fi
python -m trailgrep --data-dir "$LAB/recovered" query \
  '_index=labcheck | stats count() as n by eventName | sort -n' --start=-7d --json \
  > "$OUT/recovered.json"
python - "$OUT" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
a, b = [json.loads((d / (name + ".json")).read_text()) for name in ("groups", "recovered")]
if (a["rows"] != b["rows"] or b["meta"]["matched"] != 3 or not b["meta"]["exact"]
        or b["meta"]["partial"] or b["meta"]["approximate"]):
    raise SystemExit("Restored query differs")
PY
python -m bench.harness.restore_drill | tee "$OUT/restore.json"
python -m pytest tests/server/test_server_failover.py -o addopts='' -q -ra
python -m trailgrep --data-dir "$LAB/recovered" serve --no-workers --listen 127.0.0.1:8281
```

Log in on `http://127.0.0.1:8281/` in a fresh browser profile with the original lab user. Check the saved search, rule, case note and alert. Record time to recovery and last visible event. Stop the recovered server with Ctrl-C. The separate restore drill must report `ok=true`, 96 snapshot events, 58 resumed, 154 verified and zero replay, with damaged copies rejected.

**Local process handover.** On the recovered directory only, in two terminals with the same venv, lab paths and keys, run the last serve command with `--failover` added to **both**. Start the second after the first is healthy. Verify it waits. Stop the first, time how long the second takes to serve `/healthz`, sign in again and recheck the saved case. Stop the second. The automated handover test above also kills a lock holder. See [process ownership](../site/operations/running-more-than-one.md). A hung holder can retain the lock. This exercise does not demonstrate redundant API hosts or cross-VM SQLite failover.

**Cloud recovery.** If claiming a recovery objective on Azure, take a coordinated copy of the database, Blob prefixes, job progress and independent source manifest while writers and maintenance are stopped. Protect keys separately. Restore to an isolated destination with the same relative layout. Verify the restored configuration cannot write to the original. Repeat the deep, replay and event comparisons from step 9 against the restored copy. Record actual lost events and elapsed time against the declared objectives. If a safe independent restore cannot be performed, record it as blocked.

## 6. Prepare the corpus

Stop the local server. Return to the repository root and remove the application settings from this shell before building a fleet. Keep `LAB`, `OUT` and the venv.

```bash
cd "$ROOT"
unset TRAILGREP_DATA_DIR TRAILGREP_ENGINE TRAILGREP_OBJSTORE_URL
unset TRAILGREP_SECRET_KEY TRAILGREP_ADMIN_API_KEY
test "$(git rev-parse HEAD)" = "$CANDIDATE"
test -z "$(git status --porcelain)"
```

Choose **one** path for each environment. Never upload the public fetcher's output on the assumption that a public download grants cloud-use rights. The [dataset manifest](../../bench/datasets/fetch.py) describes the public seed as local testing only, with no stated licence. Keep the input, derived files and raw evidence private.

- **Authorized prepared copy.** Set `RAW` to the absolute path containing `copy-00` through `copy-09`. Skip fetching and multiplication. For Azure, set `AZURE_RAW` explicitly to the authorized tree. Keep permission and provenance records separate from the data.
- **Authorized 20 originals.** Set `ORIGINALS` to the absolute directory containing the 20 gzip files directly. Skip the fetch block. Run the multiplier once. Use the resulting tree for Azure only if your authorization covers this use.
- **Fresh local run.** Use the following fetch block, then multiply. Read `LICENCE-NOTE.txt` and check `fetch.json`, including the archive SHA-256 against a trusted prior inventory when available. The expected archive size is 251,688,960 bytes. A changed download needs investigation before comparison.

```bash
python -m bench.datasets.fetch flaws-cloudtrail --dest "$LAB/seed"
ORIGINALS=$(python - "$LAB/seed/flaws-cloudtrail" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
files = list((d / "files").rglob("*.gz"))
if (json.loads((d / "fetch.json").read_text())["bytes"] != 251688960
        or len(files) != 20 or len({p.parent for p in files}) != 1):
    raise SystemExit("Unexpected seed archive or layout")
print(files[0].parent)
PY
)
```

For the two paths starting with originals, choose a new destination each time. Do not combine a previous tree with fresh output.

```bash
test -d "$ORIGINALS"
RAW="$LAB/raw"
test ! -e "$RAW"
python -m bench.harness.cluster multiply --from "$ORIGINALS" --to "$RAW" \
  --copies 10 --processes 4
```

For **every** input path, prepare the independent reference (also called the oracle) before ingest. If Azure uses a different source tree, set `RAW="$AZURE_RAW"` and repeat this check. Preserve each reference under its own directory.

```bash
: "${RAW:?Set RAW to the prepared input directory}"
export RAW
ORACLE=$(mktemp -d "$LAB/oracle.XXXXXXXX")
python -m bench.harness.fleet_drills prepare --raw "$RAW" --oracle "$ORACLE"
python - "$RAW" "$ORACLE" <<'PY'
import json, pathlib, sys
from bench.harness.cloud_data import local_files
raw, oracle = map(pathlib.Path, sys.argv[1:])
if {d.name for d in raw.iterdir()} != {f"copy-{i:02}" for i in range(10)}:
    raise SystemExit("Expected exactly ten copy directories")
if any(len(list(d.glob("*.gz"))) != 20 for d in raw.iterdir()):
    raise SystemExit("Expected 20 gzip files per copy")
local_files(raw, oracle)
m = json.loads((oracle / "manifest.json").read_text())
print(len(m["files"]), m["rows"], m["raw_bytes"], m["gzip_bytes"])
PY
```

Require **200 files, 19,392,070 events and 23,892,234,520 expanded bytes**. The historical compressed total is 2,509,185,597 bytes. Gzip headers and compressor versions can change it. Record the observed total and file hashes. Use the exact same files in all measured rounds. No side files, symlinks or hidden metadata belong in `RAW`. A different event or expanded byte count cannot pass the fixed 24 GB harness. Use synthetic events from step 3 for a smaller smoke test and label it separately.

## 7. Break the local fleet

Run [both Docker failure plans](../../bench/harness/regression.md#repeat-both-docker-failure-plans-locally) from the candidate root with `RAW` set. Copy the complete Bash block, including image build and native library extraction. Run on an idle Linux Docker host. If changing hosts, transfer the authorized input and exact revision first, then check the inventory again.

| Run | What to observe |
|---|---|
| `auto-1` and `auto-2` | Each paired reader and writer crash overlaps live work. Restart counts increase, start times change and nodes return to ready without manual starts. |
| `standard-1` and `standard-2` | Confirm actual pauses, network interruption, monitored outages and interrupted merges. Record any missed scrapes. |
| [Shortage rounds](../../bench/harness/regression.md#repeat-a-round-short-of-memory-disk-or-bandwidth) | Run memory, bandwidth, disk and combined commands in that Bash session. Verify the applied limits, delayed transfers, rejected writes and disk-full evidence. Record an OOM only if measured. |
| [Storage and disk failures](../../bench/harness/regression.md#reproduce-storage-failures-with-synthetic-data) | Run the standalone store outage, the extra `store-away` plan and the 32 MiB disposable tmpfs drill. Preload the specified Python image before the offline command. Record the eight-attempt override separately from default retries. |

Keep `run`, `id` and `common` from the first block. The additional full store-away command is:

```bash
python -m bench.harness.fleet_drills run "${common[@]}" \
  --out "$run/store-away" --tag "$id-store-away" \
  --monitor --plan store-away --set TRAILGREP_BUCKET_ATTEMPTS=8
```

Require a successful verdict for each expected pass, all planned faults observed, exact audits across maintenance and zero replay. Preserve each plan, raw capture, reports and logs. Treat missing evidence as incomplete. Save the four primary `report.json` files separately for step 11. This lab uses a local storage stand-in. Do not reuse its rates as Azure capacity estimates.

## 8. Deploy on Azure

Use the [three-VM guide](../../bench/harness/three-vm-validation.md) for the exact commands. **Run its Azure branch only.** The commands below mark the handoffs between workstation and VM shells. The workload is a private engine fleet. The console from step 4 is a separate application test.

### Workstation and Azure Portal

1. Sign in with Azure CLI on the protected workstation. Select the dedicated subscription by ID. Compare the output with the approved subscription before creating anything. Set `SUBSCRIPTION` to its ID first.

```bash
: "${SUBSCRIPTION:?Set the intended Azure subscription ID}"
az login --output none
az account set --subscription "$SUBSCRIPTION"
test "$(az account show --query id -o tsv)" = "$SUBSCRIPTION"
az account show --query '{name:name,subscription:id,tenant:tenantId}' -o table
```

2. Read [acceptance criteria and VM roles](../../bench/harness/three-vm-validation.md#1-define-a-pass-before-starting). Follow [Azure provisioning steps 1 through 4](../../bench/harness/three-vm-validation.md#azure-vms-and-azure-blob-storage). Use a dedicated resource group, private VNet, three distinct private IPv4 addresses, Ubuntu 24.04 x86-64 and one dedicated private Blob container. The reference sizing is 16 vCPUs, 64 GiB RAM and at least 100 GiB free SSD per VM. Check regional and VM-family quota for all 48 vCPUs. Record actual SKU, zones, disk type, free disk and network limits.
3. Keep VM ports private. Allow SSH only from the administration route and from A to B and C for orchestration. Allow TCP 8291 through 8293 only among the three hosts. Confirm DNS, time sync and outbound HTTPS. Restrict storage to the intended networks. With a [Blob private endpoint](https://learn.microsoft.com/en-us/azure/storage/common/storage-private-endpoints), verify private DNS from each VM and restrict public access separately.
4. Give the issuer [Blob data access](https://learn.microsoft.com/en-us/azure/storage/blobs/assign-azure-role-data-access) on the test container and delegation rights on the test account as in the guide. Complete [Ubuntu bootstrap and SSH preflight](../../bench/harness/three-vm-validation.md#bootstrap-the-three-ubuntu-hosts). Install Docker **and Buildx** before the bootstrap script. Verify the host keys and both SSH hops. Resolve insufficient disk, clock drift, busy ports or absent privileges now.
5. From the workstation repo root run [build and distribute](../../bench/harness/three-vm-validation.md#3-build-once-and-distribute-the-exact-same-revision). Require `REV=$CANDIDATE` and identical image IDs on all three hosts. This deploys the local committed source without a push.
6. Issue the [user delegation SAS](https://learn.microsoft.com/en-us/azure/storage/blobs/storage-blob-user-delegation-sas-create-cli) just before the round. Set `ACCOUNT` and `CONTAINER` to the actual lab names. Use an empty protected location. The next block enters that location.

```bash
set +x
umask 077
: "${ACCOUNT:?Set the lab storage account}"
: "${CONTAINER:?Set the lab container}"
PRIVATE=$(mktemp -d "$HOME/tg-private.XXXXXXXX")
cd "$PRIVATE"
```

Run **only the SAS Bash block** in [Azure provisioning step 5](../../bench/harness/three-vm-validation.md#azure-vms-and-azure-blob-storage) here. Then run:

```bash
STORAGE_FILE="$PRIVATE/storage.env"
test -s "$STORAGE_FILE"
chmod 600 "$STORAGE_FILE"
grep -q '^TRAILGREP_AZURE_STORAGE_ACCOUNT=.' "$STORAGE_FILE"
grep -q '^TRAILGREP_AZURE_SAS_TOKEN=.' "$STORAGE_FILE"
test "$(wc -l < "$STORAGE_FILE")" -eq 2
cd "$ROOT"
```

Use only those two literal settings. Never source this file, put a SAS in a URL, dump a container environment or log a signed request. Check expiry against the entire planned round and audits. Reissue before a fresh round if needed. A running container keeps the values it started with.

### Hand off to A, B and C

1. Follow [trust and credentials](../../bench/harness/three-vm-validation.md#4-configure-mutual-trust-credentials-and-evidence-directories). **Replace** the first block's sample `STORAGE_FILE` assignment with `STORAGE_FILE="$PRIVATE/storage.env"`, use `STORE="az://$CONTAINER"` and replace all three sample IPs. The account belongs in the file, the container in the URL. No suffix, query or prefix. Record `RUN`. Keep the CA key off the VMs.
2. On each host run the permissions and probe block. Keep each `probe.json` under that host's name. All three must report `ok=true`, `competing_writers=4` and `winners=1`. On a 403 check the issuer, expiry, network rule and clock. Never bypass conditional writes, TLS or signing.

### Check Azure Blob with three synthetic events

On A, after the storage probes and **before** staging the 24 GB tree, run this once per candidate. It writes synthetic JSON to an isolated child prefix, ingests it twice and reads the index from a fresh process and data directory. This also gives you a small Azure test if the large input is unavailable. It never reads the public benchmark data.

```bash
set -euo pipefail
cd /opt/tg-lab/current
L=/srv/tg-lab
IMAGE=$(python3 -c 'import json; print(json.load(open("/srv/tg-lab/lab.json"))["image"])')
SMOKE=$(python3 - <<'PY'
import json, uuid
c = json.load(open("/srv/tg-lab/lab.json"))
if c["vm"] != "a" or not c["store"].startswith("az://"):
    raise SystemExit("Expected the Azure lab on A")
print(c["store"] + "/" + c["run"] + "/smoke-" + uuid.uuid4().hex)
PY
)
docker run --rm -i --pull=never --no-healthcheck --env-file "$L/storage.env" \
  -e TRAILGREP_CHUNK_NATIVE=require -e SSL_CERT_FILE=/trust/roots.crt \
  -v "$L/roots.crt:/trust/roots.crt:ro" --entrypoint python "$IMAGE" - "$SMOKE" <<'PY'
import datetime as dt, json, os, pathlib, subprocess, sys, tempfile, uuid
from trailgrep.objstore import open_store
root = sys.argv[1]
raw = root + "/input"
stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
events = [dict(eventTime=stamp, eventID=str(uuid.uuid4()), eventVersion="1.08",
               eventSource="iam.amazonaws.com", eventName=name, awsRegion="us-east-1")
          for name in ("ListUsers", "ListUsers", "ListRoles")]
open_store(raw).put("check.json", json.dumps({"Records": events}).encode())
with tempfile.TemporaryDirectory() as scratch:
    def cli(directory, *args):
        env = dict(os.environ, TRAILGREP_ENGINE="chunk", TRAILGREP_ENGINE_URL=root+"/index",
                   TRAILGREP_DATA_DIR=str(pathlib.Path(scratch)/directory))
        p = subprocess.run([sys.executable, "-m", "trailgrep", *args], env=env,
                           capture_output=True, timeout=180)
        if p.returncode:
            raise SystemExit(f"{args[0]} failed with exit {p.returncode}")
        return p.stdout
    for _ in range(2):
        cli("worker", "ingest", raw, "--source", "aws:cloudtrail", "--index", "labcheck", "--all-files")
    r = json.loads(cli("fresh", "query", "_index=labcheck | stats count() as n by eventName | sort -n",
                       "--start=-1h", "--json"))
    m = r["meta"]
    if (r["rows"] != [["ListUsers", 2], ["ListRoles", 1]] or m["matched"] != 3
            or not m["exact"] or m["partial"] or m["approximate"]):
        raise SystemExit("Incorrect fresh read")
    print("PASS: exactly three events after two ingests and a fresh read")
PY
```

Require the three-event PASS message. If ingest or fresh read fails, stop before committing to a full round. Inspect the Blob account, permissions, routes and the three probe results without exposing the SAS. Include `smoke-*` in cleanup of this run. This small check does not test parallel workers, node failure or performance.

### Stage and start the distributed round

1. Only with an authorized cloud input, set `RAW="${AZURE_RAW:?Set the authorized Azure input path}"` on the workstation, then follow [stage and verify](../../bench/harness/three-vm-validation.md#5-prepare-the-24-gb-input-on-a). Copy to A once. On later rounds retain A's identical local tree, skip the directory creation and transfer, repeat `lab prepare`, `lab stage` and `lab verify` for the fresh prefix. Require `verified_files=200` and the original counts and digests.
2. Open a persistent Bash session on A. Keep the helpers and `E` from staging. Choose the round from step 9 **before** starting. Run [fleet startup and monitoring](../../bench/harness/three-vm-validation.md#6-start-the-fleet-and-capture-monitoring). Require nine healthy, ready nodes and nine authenticated scrapes. Anonymous scrapes must return 401. Require two growing query logs, increasing remote reader counters and an outstanding ingest backlog before injecting a crash.

A runs a reader, two writers, both planners and evidence collection. B and C each run a reader and two writers. Each reader has eight scan workers. Keep six single-worker writers, 8,000-row chunks, automatic compression, 16,000-event batches, 64 partitions and 30-second leases. If a host is unreachable, keep it in the inventory. A successful query served by local fallback cannot prove distributed execution.

## 9. Test failures on Azure

Use a fresh run ID, empty index prefix and separate evidence directory for every row and repetition. Export evidence and [stop and remove the previous lab containers](../../bench/harness/three-vm-validation.md#stop-the-fleet-and-remove-only-lab-resources) **before** changing `lab.json`. Reuse matching image IDs and the checked local raw tree. Repeat the trust, probes, staging and startup steps for each fresh run.

| Order | Procedure in the three-VM guide | Required observations |
|---|---|---|
| 1. Control | [No-fault variant](../../bench/harness/three-vm-validation.md#run-a-control-round-without-a-fault) | Save the initial states after readiness. Skip crashes. Compare final states and use `--control` and `windows = 0`. Nine unchanged start times and restart counts. |
| 2. Paired crashes | [Crash commands](../../bench/harness/three-vm-validation.md#7-kill-readers-and-writers-together-twice) | During active ingest stop B's reader and both writers together. Let Docker recover them. Repeat on C. Keep both windows and `windows = 2`. Require new start times, higher restart counts and readiness without manual repair. |
| 3. Stalls and pressure | [Single fault procedure](../../bench/harness/three-vm-validation.md#run-one-additional-fault-per-fresh-deployment) | Separate rounds for a 75-second freeze and a 60-second CPU limit. Record actual missing scrapes or throttling, then restore the original settings. Use one B window and `windows = 1`. |
| 4. VM interruption | Same single-window procedure, Azure Portal | Stop only B during ownership, keep it down for 90 seconds, then start it. Verify lease takeover, original private address, Docker startup and readiness without a manual container start. Keep A and C serving. This proves recovery after a VM returns. Automatic VM replacement requires its own observed test. |
| 5. Other failures | [Additional fault table](../../bench/harness/three-vm-validation.md#9-run-the-remaining-faults-on-fresh-prefixes) | Separate memory pressure, disk refusal, network isolation and total storage interruption. Use a reversible, lab-only change with an independent rollback path. Confirm each fault actually took effect. |

Only use the crash commands on the verified test containers. Do not stop the controller on A. A force-killed worker, a graceful stop, a frozen process and a stopped VM test different paths. For graceful drain send SIGTERM to a lab writer separately. Check that claims stop, ownership is released and restart does no duplicate work.

**Special cases.** B may refuse readiness during an intentional disk-floor test. Record the refusal, remove the override and recheck recovery in a clean deployment. Do not relax the normal nine-node gate. A memory limit change without a measured OOM does not prove OOM recovery. If every storage route is down beyond the retry deadline, require bounded explicit errors, never a successful partial or empty answer. Preserve any failed availability verdict. Report outage handling separately and verify full recovery after access returns.

### Decide each normal round

Follow [audit before and after compaction](../../bench/harness/three-vm-validation.md#8-audit-before-and-after-compaction), using the chosen control or one-window substitutions. Never invent a time window. Stop and repeat with a fresh prefix if ingest finished before the fault or either client missed it.

- **Source and completion.** `source-check.json` verifies all 200 files. `status.json` has 200 done, 19,392,070 events and zero failed, partial, left or held. `replay.json` reports no new work or rejected records.
- **Read correctness.** In both `verdict-before.json` and `verdict-after.json` require `passed=true` and two clients. Both must answer before, during and after each planned failure. Require zero failed, wrong, partial or unverified user responses and the final count within 60 seconds of recorded completion. The verdict field `failures` lists the injected windows. Its length should match the plan.
- **Write correctness.** Both deep checks must report the exact event total and zero unresolved receipts. Both independent audits must report zero missing, extra and changed events. The audit compares path, ordinal and selected field digests. It cannot certify every JSON field byte for byte.
- **Storage.** Keep the complete and post-compaction inventories. After the checks, stop all clients, writers and readers. Follow the isolated sweep block only on this run's disposable prefix after the grace period (305 seconds for the documented default). Require a third clean deep check and audit. Use `inventory-after-sweep.json` for retained bytes. Without a sweep, label the result post-compaction only.

A zero exit status without the underlying files is insufficient. If a check fails, preserve the untouched evidence before debugging. Start with [diagnosing an incomplete run](../../bench/harness/three-vm-validation.md#diagnose-an-incomplete-run).

## 10. Monitor and soak

Use a lab copy of [Prometheus configuration](../../deploy/monitoring/prometheus.yml), [rules](../../deploy/monitoring/trailgrep.rules.yml) and the [Grafana dashboard](../../deploy/monitoring/trailgrep.grafana.json). Configure all nine static HTTPS targets, the lab CA and a private credentials file. Set the writer inventory to six. For CLI-only planners follow the monitoring note in [fleet startup](../../bench/harness/three-vm-validation.md#6-start-the-fleet-and-capture-monitoring). Keep every failed target visible.

1. Check anonymous and wrong-token scrapes fail and the right token returns metrics on both roles. Confirm changes in per-node CPU, quota throttling, memory, disk, file descriptors, queue waits, retry counters, ingest progress and search latency. Mark a missing counter unavailable rather than entering zero.
2. Outside timed runs, interrupt a single test scrape target for longer than the rule's configured hold time. Verify the alert changes from pending to firing, reaches the designated test receiver and clears after restoration. Capture UTC times for fault, detection, delivery and recovery. Confirm a planned writer shutdown is distinguishable from a surprise outage. See [monitoring checks](../site/operations/metrics.md).
3. **Distributed hold.** Start a new paired Azure round. In the audit block replace the single post-completion `sleep 180` with `sleep 28800`. Keep both clients, all scrapes and watch-mode writers active. Check free evidence disk, credential lifetime and query log growth throughout. Finish all step 9 checks. This measures sustained searches over a completed index with idle writers.
4. **Native resource soak.** After shutting down other jobs on A, use the [native eight-hour instructions](../../bench/harness/three-vm-validation.md#repeat-the-native-eight-hour-soak-on-an-idle-vm). Keep `E`, `IMAGE` and `SOAK` in A's shell. This creates local indexes under repeated writes, reads and compaction. Verify the saved samples independently with the same image.

```bash
cd /opt/tg-lab/current
test -s "$E/$SOAK/report.json"
test -s "$E/$SOAK/samples.jsonl"
docker run --rm --pull=never --network none --no-healthcheck \
  -v "$PWD/bench:/lab/bench:ro" -v "$E:/evidence:ro" -w /lab \
  -e PYTHONPATH=/lab -e TRAILGREP_CHUNK_NATIVE=require --entrypoint python \
  "$IMAGE" -m bench.harness.soak --out "/evidence/$SOAK" --verify
```

Require `verified=true`, native reader and writer, a completed 28,800 seconds or more, at least 240 samples for eight hours, no gap over 120 seconds and no violations. Review RSS, thread, descriptor, file count and disk growth against the [soak thresholds](../../bench/harness/regression.md#validate-the-soak-separately). Keep both files. A stopped longer job does not qualify. State the observed limits and duration instead of promising zero leaks.

## 11. Compare with main

Make **two separate comparisons**. Keep failed attempts visible. Never substitute a historical report, unit fixture or partially captured run.

### Azure workload

For each revision run at least three clean repetitions of the same scenario. Alternate the order on the same idle VMs. Start each with an empty prefix. Keep the original input, configuration, query mix, clients, CPU and memory limits, storage policy and region unchanged. Use [matched measurement windows](../../bench/harness/three-vm-validation.md#compare-the-same-windows-on-every-cloud). Keep control, crash and pressure rounds in separate tables.

Use `BASE` from step 1 for the comparison and name the main tip separately if it differs. Build the baseline from its own clean checkout. Keep a compatible harness fixed and record both hashes. If the baseline lacks required TLS, metrics or instrumentation, describe the incompatibility and block the affected comparison. Never weaken network security to get a number.

| Metric | Calculation or evidence |
|---|---|
| Read latency and rate | Client p50, p95 and p99 in ms, successes per elapsed second and request count. Report cold, warm, mixed and fault windows separately. Paced clients measure observed throughput only. |
| Writes | Verified events and expanded MB divided by elapsed ingest seconds. Use the same starting point on both revisions. Report full-batch p95 in ms separately from end-to-end visibility delay. |
| Recovery | Seconds from first fault signal to readiness and to the next confirmed correct response. Include missing scrapes, errors, partial results and exact final counts. |
| Incremental storage | Sum current index prefix bytes after sweep, including segments, token indexes, chunks, auxiliary objects and checkpoints. Do not add segment internals twice. Divide by expanded input bytes and separately by actual compressed input bytes, then multiply by 100. |
| Total footprint | Compressed source plus incremental index bytes. Show Azure versions, retained deletes, backups, local disks and request charges separately. A prefix listing alone cannot give a bill. |

Use the median of per-run values. Record `100 × (candidate / baseline − 1)`. Treat zero or missing denominators as unavailable. Fail a median latency or footprint increase above 5%, or a throughput drop above 5%. A functional failure blocks performance sign-off.

### Repository regression gate

The [timed evidence procedure](../../bench/harness/regression.md#build-the-timed-evidence) requires a **trusted external lab controller**. The repository validates and replays captures. It does not supply that controller. Without it, retain the Azure measurements and mark P0 54 blocked. Cloud summaries and the four Docker correctness reports alone cannot satisfy this gate.

On the recording host, capture three or more timed runs per revision using `bench.harness.timed_metrics --record` with the independently verified inventory. Follow the [comparison layout](../../bench/harness/regression.md#compare-the-two-revisions). Put verified timed summaries in `base/<run>` and `candidate/<run>` and the four primary candidate reports in `drills/<run>`. Keep original captures separately for replay. From the clean candidate checkout:

```bash
cd "$ROOT"
test "$(git rev-parse HEAD)" = "$CANDIDATE"
test "$(git merge-base HEAD "$MAIN_REF")" = "$BASE"
python -m bench.harness.regression --base-ref "$MAIN_REF" \
  --base bench/out/evidence/base/*/metrics.json \
  --candidate bench/out/evidence/candidate/*/metrics.json \
  --drills bench/out/evidence/drills/*/report.json \
  --out "$OUT/comparison.json"
```

Exit 0 passes the evidence and timing checks. Exit 1 means a regression. Exit 2 requires inspection of evidence, correctness or invocation errors. The default gate checks the 5% median budget and catches a single candidate result worse than twice that tolerance relative to the baseline median. Review the [verdict rules](../../bench/harness/regression.md#reading-the-verdict) and preserve the underlying logs.

## 12. Review all 54 controls

Open the [54-item acceptance checklist](../../bench/results/single-tenant-p0-checklist.md) beside `$OUT/p0.csv`. Review the requirement and limits for **each ID**. The table gives starting points for evidence. A green test file does not authorize a whole range of passes. Test paths below are relative to [tests](../../tests/). To rerun a named file, for example, use `python -m pytest tests/cluster/test_cluster_ingest_retries.py -o addopts='' -vv` in the clean test environment.

| IDs | Where to look | Evidence needed beyond the test name |
|---|---|---|
| 01–03 | `server/test_publication_guards.py`, `cluster/test_cluster_ingest_after_publish.py`, `cluster/test_cluster_faults.py` | No silent partial success. Crash on either side of publication. Reconcile acknowledged input and require zero replay. |
| 04–07 | `engine/test_chunk_verify.py`, `cluster/test_cluster_unsettled_publication.py`, `objstore/test_objstore_lease.py`, `cluster/test_cluster_ingest_restore.py` | Detect corruption and unsettled receipts, fence stale owners and run the step 5 restore. Record remote restore scope. |
| 08–10 | `cluster/test_admission_guards.py`, `cluster/test_readerpool.py`, `aws/test_storage_capacity.py` | Bounded admission, queue size, timeout and 429 outcomes. Show storage permits returned and renewal capacity preserved. |
| 11–14 | `query/test_aggregation_guards.py`, `cluster/test_cluster_telemetry.py`, `query/test_query_stage_deadline.py`, `engine/test_chunk_cold.py` | Prove memory rejection, pressure deferral, deadline propagation and cancellation. Check work and resources after client disconnect. |
| 15–17 | `cluster/test_writer_disk_room.py`, `cluster/test_cluster_ingest_retries.py`, `cluster/test_cluster_stop_merges.py` | Real ENOSPC on a disposable volume, bounded retries, interrupted compaction and clean sweep. |
| 18–21 | `cluster/test_cluster_search.py`, `cluster/test_cluster_ingest_worker_exit.py`, `deploy/test_deploy_cluster.py`, `server/test_server_readyz.py` | Distinguish stalled readers and writers, health checks, liveness and readiness. Verify Docker's observed behavior. |
| 22–24 | `cluster/test_readerpool.py`, `cluster/test_admission_guards.py`, lease and pressure measurements | Show worker replacement, load shedding, continued renewals and no stuck slots or leases. |
| 25–27 | Steps 7 and 9 | Pair failures under live searches, isolate the store and rehearse a graceful drain separately. |
| 28–30 | `cluster/test_cluster_transport.py`, `cluster/test_cluster_telemetry.py` | HTTPS and scrape authentication on both roles. Account for every node's resources, capacity, active work, rejections and queues. |
| 31–33 | `deploy/test_deploy_canary.py` and client/worker logs | Timings, committed events, backlog and age. Track a known input until it is searchable. |
| 34–36 | Step 9 inventories, cache and storage metrics | Segment, chunk and metadata bytes, cold/warm differences, operations, errors, retries and waits. |
| 37–39 | `aws/test_storage_capacity.py` and fault timeline | Lease loss, checkpoints, contention and lock waits. Match worker recovery to actual restart and readiness times. |
| 40–41 | `deploy/test_deploy_monitoring.py`, steps 2 and 10 | Keep missing targets visible, test the rules and verify dashboard behavior and notifications. |
| 42–43 | `engine/test_chunk_cache_room.py`, native samples and sweep | Verified growth, cleanup, cache eviction and scratch space after load. |
| 44–46 | `cluster/test_cluster_wire.py`, `cluster/test_cluster_transport.py`, `cluster/test_cluster_settings_doc.py`, `server/test_server_config.py` | Inspect redaction, signing, invalid credentials and rejection of unsafe configuration. |
| 47–49 | Primary Docker reports, shortage runs and Azure client logs | Monitored fleet, mixed load, two clients, verified failures and measurements of applied resource limits. |
| 50 | Both step 10 runs | Completed and independently verified native soak. Record the separate distributed hold and its coverage. |
| 51 | `bench.harness.cloud_data` and `bench.harness.cloud_check` | Verify the source independently and compare every ordinal and selected-field digest before and after maintenance. |
| 52 | Independent S3-compatible service | Follow the separate check below. Azure-only evidence leaves this control open. |
| 53 | Step 10 monitoring exercise | Match the induced failure and recovery to a delivered alert in an authorized test destination. |
| 54 | Step 11 | Verify both revisions, the original measurements, all correctness reports and the performance verdict. |

### S3 compatibility when claiming P0 52

This is separate from the Azure fleet. If you have no independent S3-compatible service, enter `BLOCKED` with that reason. Use an isolated test bucket, credentials for that bucket alone and data authorized for this endpoint. Configure the [storage adapter](../site/ingestion/storage/index.md). Set `S3_ROOT` to the bare test bucket URL. Use the same verified `RAW` and `ORACLE` pair from step 6, with a fresh prefix. The small fixture from step 3 remains on the workstation.

```bash
: "${S3_ROOT:?Set the dedicated s3:// bucket root}"
[[ "$S3_ROOT" =~ ^s3://[a-z0-9][a-z0-9.-]+$ ]]
S3_RUN="tg-$(date -u +%Y%m%d%H%M%S)-$(openssl rand -hex 3)"
S3_TRIAL="$S3_ROOT/$S3_RUN"
python -m bench.harness.storage_probe --test-prefix "$S3_TRIAL/probes"
(
  export TRAILGREP_DATA_DIR="$LAB/$S3_RUN" TRAILGREP_ENGINE=chunk
  export TRAILGREP_ENGINE_URL="$S3_TRIAL/index"
  python -m trailgrep ingest "$LAB/input" --source aws:cloudtrail --index labcheck --all-files
  python -m trailgrep --data-dir "$LAB/$S3_RUN-reopen" query \
    '_index=labcheck | stats count() as n by eventName | sort -n' --start=-7d --json
)
for action in stage verify; do
  python -m bench.harness.cloud_data "$action" --raw "$RAW" \
    --oracle "$ORACLE" --url "$S3_TRIAL/raw/"
done
```

Require one winner out of four, a newly opened client returning the same exact groups as `groups.json` and all 200 verified objects. Record the implementation and version tested. Never label an emulator result as a live AWS run. Remove only this trial prefix once evidence is safe.

## 13. Report and clean up

### Record the decision

Use one line for every ID in `p0.csv`. Keep the ID and control name unchanged. Store a short, sanitized evidence file under `OUT` and enter its relative path in `evidence`. Use `notes` for the run ID, exact metric or failure, scope and action needed. One file can describe several controls if the individual results are identifiable. Use these statuses:

- **PASS** requires a verified observation on this candidate with evidence.
- **FAIL** means the observed behavior violated the requirement. Preserve the first failure.
- **BLOCKED** means a prerequisite or sufficient evidence was missing. State what is needed.
- **NOT_RUN** means no result is available. A deliberately omitted check stays open.

Run this completeness check from the candidate root after review. It checks IDs, labels and evidence files. It cannot judge their contents. Keep the CSV even on a nonzero exit.

```bash
python - "$OUT" <<'PY'
import collections, csv, pathlib, re, sys
root = pathlib.Path(sys.argv[1]).resolve()
doc = pathlib.Path("bench/results/single-tenant-p0-checklist.md").read_text()
expected = [(i, title.strip()) for i, title in re.findall(r"^\| (\d\d) \| ([^|]+) \|", doc, re.M)]
with (root / "p0.csv").open(newline="") as f:
    rows = list(csv.DictReader(f))
if len(rows) != 54 or [(r["id"], r["control"]) for r in rows] != expected:
    raise SystemExit("Missing, reordered, duplicated or renamed P0 controls")
for r in rows:
    status = r["status"]
    if status not in {"PASS", "FAIL", "BLOCKED", "NOT_RUN"}:
        raise SystemExit("Invalid status for " + r["id"])
    if status in {"PASS", "FAIL"}:
        ref = pathlib.Path(r["evidence"])
        p = (root / ref).resolve()
        if ref.is_absolute() or root not in p.parents or not p.is_file() or not p.stat().st_size:
            raise SystemExit("Missing evidence for " + r["id"])
    if status != "NOT_RUN" and not r["notes"].strip():
        raise SystemExit("Missing observation or blocker for " + r["id"])
print(dict(collections.Counter(r["status"] for r in rows)))
print("Open controls:", [r["id"] for r in rows if r["status"] != "PASS"])
sys.exit(0 if all(r["status"] == "PASS" for r in rows) else 1)
PY
```

Create a private `report.md` using this template. Include one result per round and links to the reviewed evidence, including failed attempts.

```text
Decision                        PASS / FAIL / INCOMPLETE
Tested scope and exclusions
Candidate, main tip, merge base, harness SHA, image ID
Operator, UTC start/end, region, zones, VM SKU, disk and network
Input provenance, digest, files, events, compressed and expanded bytes
Python / Rust / web / integration / browser results and skips
Push, rule, case, access controls, delivery and restore results
Round ID | revision | provider | fault | evidence | observed outcome
Read window | clients | successes/errors/partial | QPS | p50/p95/p99 ms
Write events/s | expanded MB/s | batch p95 ms | visibility lag
Restart counts | recovery seconds | replay | missing/extra/changed
Post-compact bytes | post-sweep bytes | % raw | % gzip | retained versions
Native soak | distributed hold | duration | growth | alert receipt and clearance
Median deltas and worst run | regression exit | open P0 IDs and owners
Evidence location | cleanup verification | retained resources and expiry
```

Use **FAIL** for an observed required failure and **INCOMPLETE** for missing required evidence without an observed failure. State a narrower result such as “Azure paired recovery passed” when appropriate. An all-54 pass requires actual evidence for every row. Application, browser, provider and deployment checks still need their own decisions. Review the [production checklist](../site/operations/production-checklist.md) before exposing a service.

### Always clean up, including after an aborted run

1. Preserve sanitized summaries, hashes, timestamps, per-host probes, observed failures, client verdicts and audits in protected storage. Check that the copies can be opened. Exclude SAS values, env files, keys, authorization headers, raw events, session cookies, signed URLs and full container inspections from shared reports.
2. Undo any active fault first. Restore limits and connectivity, unpause affected containers and stop the lab scraper. Follow [label-checked teardown](../../bench/harness/three-vm-validation.md#stop-the-fleet-and-remove-only-lab-resources) while each host still has its matching configuration. If the readers were already stopped for sweep, verify their state before removal. Check for partial starts.
3. Stop local test servers and the dedicated optional Quickwit node. Remove temporary role assignments and SSH authorizations. Expire the test SAS, dispose of lab-only secrets and check retained versions, snapshots, private endpoints, DNS links, disks and network charges.
4. In Azure Portal inspect every resource in the recorded group against the initial inventory. Delete the group only if it contains exclusively this disposable lab and evidence is secure. Otherwise remove the individual authorized lab resources. Verify the result and list anything retained, its owner, reason and expiry.
