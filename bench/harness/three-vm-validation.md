# Test Trailgrep on three VMs with Azure Blob, Amazon S3 or Google Cloud Storage

Use this runbook for one tenant on the built-in chunk engine. Run one cloud at a time in a dedicated test account. Budget for three VMs, disks, object requests, storage, inter-zone traffic and the test's duration. No step needs a company network, a production credential or an existing log bucket. The driver can start and remove labeled test containers. It cannot provision VMs or delete a cloud bucket.

## 1. Define a pass before starting

| Check | Required evidence |
|---|---|
| Source | 200 gzip objects, 2,509,185,597 compressed bytes, 23,892,234,520 uncompressed bytes, 19,392,070 events. Both upload and independent readback pass. |
| Topology | Three readers with eight scan workers each, six single-worker writers, two concurrent planners, shared object storage, 64 source partitions, a 30-second lease, 16,000-event batches, 8,000-row chunks and automatic compression. |
| Failures | During live ingest, simultaneously kill one reader and both writers on B. Repeat on C after B recovers. Confirm new container start times, higher restart counts and successful readiness checks. No manual restarts or data repair. |
| Searches | Both clients complete successful searches before, during and after each failure. Zero partial, failed, wrong or unverified answers. Each sees the final count within 60 seconds of the recorded completion time. |
| Durability | Final status has all 200 files complete, no failed, partial or pending files. An idle writer reprocesses zero events. The deep check succeeds with zero unresolved receipts. Before and after compaction, the independent audit finds zero missing, extra or changed events. |
| Comparison | Repeat from fresh prefixes. Compare medians of at least three baseline and three candidate runs on unchanged hardware. Use a 5% regression budget for time, throughput and footprint. Record every failed or interrupted run. |

The identity check uses the source path plus ordinal. It also compares the SHA-256 of a canonical selection of four fields per event, including the event ID. It does not compare the entire original JSON byte for byte. The separate source check compares every compressed object and its uncompressed digest. Search page hashes establish repeatability, not a second copy of every result row.

## 2. Provision one of these three environments

Start with three private Ubuntu 24.04 LTS x86-64 VMs of the same size, **16 vCPUs, 64 GiB RAM and at least 100 GiB free SSD per VM**. These are example test capacities. Use the same VM family within a comparison. Keep all resources in one region. Use different availability zones for failure-domain tests and record the placement. Set a teardown time and a cost alert before provisioning.

| Host | Example private address | Processes |
|---|---|---|
| A | 10.42.0.11 | Reader, writers 1 and 2, two query clients, status and verification tools, metrics collector |
| B | 10.42.0.12 | Reader, writers 1 and 2, first fault target |
| C | 10.42.0.13 | Reader, writers 1 and 2, second fault target |

Allow SSH only from your administration host or bastion. Allow TCP 8291, 8292 and 8293 only from the three lab addresses. Do not expose them publicly. Permit DNS, clock synchronization and HTTPS to the selected storage service and approved build sources. Check NTP on each host with `timedatectl show -p NTPSynchronized`. Keep A available because it owns the evidence and the test clients. This validates distributed engine reads and writes. UI authentication, a redundant API and SQLite failover require separate tests.

### Azure VMs and Azure Blob Storage

1. Create a disposable resource group, VNet, private subnet, network security group and three Linux VMs. Use the addresses above or substitute the real private IPs everywhere.
2. Create a dedicated general-purpose v2 storage account and a private blob container, for example `tglabtest`. Require HTTPS. Restrict access to the VNet via a storage service endpoint or a private endpoint with working private DNS. Test connectivity from inside Docker too.
3. Issue a container-scoped, HTTPS-only SAS with read, list, create, write and delete rights on the test container. Make its lifetime cover the whole round and cleanup. Prefer a short-lived user delegation SAS. Store its query string without a leading question mark in the protected file below. Omit any account key. The driver uses `az://tglabtest` as the store and obtains the account name separately.
4. The checkpoint and lease code needs conditional writes. Review [Azure Blob concurrency](https://learn.microsoft.com/en-us/azure/storage/blobs/concurrency-manage) and [user delegation SAS](https://learn.microsoft.com/en-us/azure/storage/blobs/storage-blob-user-delegation-sas-create-cli). If the probe fails, stop before staging input.

```text
TRAILGREP_AZURE_STORAGE_ACCOUNT=yourlabaccount
TRAILGREP_AZURE_SAS_TOKEN=replace-with-the-container-sas
```

### AWS EC2 and Amazon S3

1. In a disposable AWS account, create three EC2 instances in private subnets of one VPC. Use a security group scoped to the lab and an S3 gateway endpoint or approved egress. Create an empty, private, general purpose S3 bucket in the same region. Keep Block Public Access on.
2. Attach a dedicated instance profile. Allow `s3:ListBucket` on the bucket and `s3:GetObject`, `s3:PutObject` and `s3:DeleteObject` on the run prefix. The probe needs delete access under its own prefix. Scope listing by prefix if the bucket is shared with other lab runs. If using SSE-KMS, grant only the required key operations for that test key.
3. Use the actual bucket region in the file below. Confirm the instance profile works **from the containers**. For IMDSv2 over a Docker bridge, configure the hop limit appropriately on these isolated hosts. Alternatively deliver expiring STS credentials in the file as `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN`. Environment credentials do not refresh themselves. Use `s3://your-unique-lab-bucket`.
4. Check [S3 conditional writes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html) and [instance metadata options](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html). Never grant bucket administration to the test workload.

```text
AWS_REGION=us-east-1
```

### Google Compute Engine and Cloud Storage

1. In a disposable project, create a private VPC subnet, three Compute Engine VMs and scoped ingress firewall rules. Use Private Google Access or controlled egress. Create a regional bucket with public access prevention and uniform bucket-level access.
2. Create a dedicated service account with object access only on that bucket, for example bucket-scoped Storage Object Admin for this disposable lab. Create a temporary HMAC key for it. Use `gs://your-unique-lab-bucket`. The adapter uses the Cloud Storage XML API. A JSON service account file alone does not satisfy this driver.
3. Put the access ID and secret below in the private file. Confirm the [interoperability requirements](https://cloud.google.com/storage/docs/interoperability) and [HMAC credential lifecycle](https://cloud.google.com/storage/docs/authentication/hmackeys). Wait for the key to become active before probing. A provider accepting unconditional replacements in a conditional race is a hard failure.

```text
TRAILGREP_GCS_HMAC_ACCESS_ID=replace-with-access-id
TRAILGREP_GCS_HMAC_SECRET=replace-with-hmac-secret
```

In every environment, isolate the entire run prefix. Do not configure storage lifecycle deletion during the exercise. Object versioning and soft deletion may retain additional billable bytes. Never put credentials, account keys, SAS parameters or signed URLs in the store URL, a shell history, logs or the source tree.

## 3. Build once and distribute the exact same revision

Run these commands on the machine that holds the **local** Git branch. No push is required. Set up SSH aliases `tg-a`, `tg-b` and `tg-c` for the three VMs. Require verified SSH host keys. Each host needs Docker Engine with its daemon enabled at boot, Python 3.10 or newer, Bash, PyYAML, OpenSSL, curl, tar and a trusted operator with Docker access. Docker administration is privileged. Do not share the hosts with untrusted users.

```bash
set -euo pipefail
git status --short
REV=$(git rev-parse HEAD)
printf '%s\n' "$REV"
git archive --format=tar.gz -o "/tmp/$REV.tgz" "$REV"
for vm in tg-a tg-b tg-c; do
  scp "/tmp/$REV.tgz" "$vm:/tmp/tg-source.tgz"
  ssh "$vm" "set -eu
    sudo install -d -o \$(id -u) -g \$(id -g) -m 0755 /opt/tg-lab
    sudo install -d -o \$(id -u) -g \$(id -g) -m 0700 /srv/tg-lab
    mkdir /opt/tg-lab/$REV
    tar -xzf /tmp/tg-source.tgz -C /opt/tg-lab/$REV
    ln -sfn /opt/tg-lab/$REV /opt/tg-lab/current"
done
ssh tg-a "cd /opt/tg-lab/$REV && docker build -f deploy/docker/Dockerfile -t trailgrep-lab:$REV ."
for vm in tg-b tg-c; do
  ssh tg-a "docker image save trailgrep-lab:$REV" | ssh "$vm" docker image load
done
for vm in tg-a tg-b tg-c; do
  ssh "$vm" "docker image inspect trailgrep-lab:$REV --format '{{.Id}}'"
done
```

The three image IDs must match. Use a fresh revision directory for each build. For a repeat on the same revision reuse the existing image, change the run ID on all hosts and use a fresh evidence directory. For an older baseline without these helpers, keep this harness checkout and build the engine image from the baseline archive. Record different harness and engine hashes. A baseline without node TLS requires an authenticated encrypted proxy or an isolated equivalent test harness. Never silently downgrade the production test.

## 4. Configure mutual trust, credentials and evidence directories

Run the following in a protected temporary directory on the administration machine. Use your own CA instead if available. Update the IPs to the chosen private addresses before issuing certificates. Each key stays out of Git. Protect the CA key offline and never copy it to a node. The server certificates authenticate the hosts. A shared HMAC key authenticates search requests. A separate bearer token authenticates scrapes. These are not client certificates.

```bash
set -euo pipefail
umask 077
SECRETS=$(mktemp -d)
cd "$SECRETS"
openssl req -x509 -newkey rsa:3072 -nodes -days 14 -subj /CN=tg-lab-ca \
  -addext basicConstraints=critical,CA:TRUE -keyout ca.key -out ca.crt
printf 'TRAILGREP_CLUSTER_KEY=%s\n' "$(openssl rand -hex 32)" > signing.env
printf 'TRAILGREP_METRICS_TOKEN=%s\n' "$(openssl rand -hex 32)" > metrics.env
for pair in a:10.42.0.11 b:10.42.0.12 c:10.42.0.13; do
  host=${pair%%:*}
  addr=${pair#*:}
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$addr" -keyout "$host.key" -out "$host.csr"
  printf 'subjectAltName=IP:%s\nextendedKeyUsage=serverAuth\n' "$addr" > "$host.ext"
  openssl x509 -req -in "$host.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -days 7 -extfile "$host.ext" -out "$host.crt"
  scp "$host.key" "tg-$host:/srv/tg-lab/node.key"
  scp "$host.crt" "tg-$host:/srv/tg-lab/node.crt"
  scp ca.crt signing.env metrics.env "tg-$host:/srv/tg-lab/"
done
```

On **each VM**, create `/srv/tg-lab/storage.env` with only the provider settings in step 2 using your secret manager or a private editor. Use one literal `NAME=value` per line. No shell quotes and no `export`. Confirm the file exists even if the cloud role supplies credentials. Never run `set -x`, print the env files or save a complete Docker inspect dump. Restrict Docker daemon access because operators can read container environments.

Save this as `/srv/tg-lab/lab.json` on every VM. Replace the image suffix with the full Git hash, the store with your actual URL and the run name with a globally fresh lowercase ID. Use the same run, image, hosts and store everywhere. Set `vm` to `a`, `b` or `c` on the corresponding VM.

```json
{
  "run": "tg-20261228-001",
  "vm": "a",
  "hosts": {"a": "10.42.0.11", "b": "10.42.0.12", "c": "10.42.0.13"},
  "image": "trailgrep-lab:abcdef123456",
  "store": "az://tglabtest"
}
```

Run on all three VMs. Keep evidence writable by the image user, UID 10001. Commands below assume the operator also belongs to the evidence directory group. Use the same operator account throughout.

```bash
set -euo pipefail
umask 077
cd /srv/tg-lab
chmod 600 storage.env signing.env metrics.env lab.json
cat /etc/ssl/certs/ca-certificates.crt ca.crt > roots.crt
chmod 644 node.crt roots.crt
sudo chown 10001:10001 node.key
sudo chmod 400 node.key
RUN=$(python3 -c 'import json; print(json.load(open("lab.json"))["run"])')
sudo install -d -m 2770 -o 10001 -g "$(id -g)" "/srv/tg-lab/$RUN"
cd /opt/tg-lab/current
python3 -m bench.harness.three_vm probe
```

Expect `ok=true`, four competitors and exactly one winner. This exercises conditional create, read with tag, range read, listing, compare-and-swap, stale-write rejection and cleanup. **Stop if any VM fails the probe.** Verify credentials, clock, TLS roots and networking. Never replace conditional writes with unconditional writes. A signed request reaching a storage endpoint is insufficient proof of safe concurrency.

## 5. Prepare the 24 GB input on A

Supply the original ten-copy data tree under `/srv/tg-lab/raw`. Use an authorized copy of the benchmark input. Keep it outside the checkout. The expected structure is `raw/copy-00/flaws_cloudtrail00.json.gz` through `raw/copy-09/...`. If starting from the 20 base gzip files instead, create the tree on A with the existing multiplier. Run only on a fresh destination.

```bash
cd /opt/tg-lab/current
PYTHONPATH=src python3 -m bench.harness.cluster multiply \
  --from /srv/tg-lab/original-20 --to /srv/tg-lab/raw --copies 10 --processes 4
```

Use a newly opened shell on A and the following helpers. On B and C use the same `cd`, `set` and `lab` function. For automation, the remote function below assumes A has a secure SSH route to B and C with verified aliases. If SSH is only available from a bastion, run the indicated remote steps in separate terminals and timestamp the events on A.

```bash
set -euo pipefail
cd /opt/tg-lab/current
lab() { python3 -m bench.harness.three_vm "$@"; }
remote() { ssh "tg-$1" "cd /opt/tg-lab/current && python3 -m bench.harness.three_vm $2"; }
RUN=$(python3 -c 'import json; print(json.load(open("/srv/tg-lab/lab.json"))["run"])')
E=/srv/tg-lab/$RUN
find /srv/tg-lab/raw -type f -name '*.gz' | wc -l
sudo chown -R 10001:"$(id -g)" /srv/tg-lab/raw
sudo chmod -R u+rX,g+rX,o-rwx /srv/tg-lab/raw
lab prepare | tee "$E/prepare.log"
lab stage | tee "$E/stage.json"
lab verify | tee "$E/source-check.json"
```

Verify the exact totals from step 1, including `verified_files=200`. Stage can resume if interrupted. It refuses to overwrite mismatched files. Stage and verify each read back approximately 2.51 GB. Keep the independent oracle and full local input intact until the last audit finishes. Do not reuse a run whose index already contains data.

## 6. Start the fleet and capture monitoring

Run on A. A successful client alone can hide local fallback, so collect per-node measurements. Keep failed endpoints in the inventory. The header file stays outside evidence and avoids putting the token on the command line.

```bash
lab start
remote b start
remote c start
lab inspect
remote b inspect
remote c inspect
umask 077
L=/srv/tg-lab
awk -F= '{print "Authorization: Bearer " $2}' "$L/metrics.env" > "$L/scrape.header"
readarray -t IPS < <(python3 -c 'import json; print(*json.load(open("/srv/tg-lab/lab.json"))["hosts"].values(),sep="\n")')
scrape() {
  local stamp addr port file
  stamp=$(date +%s)
  for addr in "${IPS[@]}"; do
    for port in 8291 8292 8293; do
      file="$E/$stamp-$addr-$port"
      curl -fsS --noproxy '*' --max-time 3 --cacert "$L/ca.crt" \
        -H "@$L/scrape.header" "https://$addr:$port/metrics" -o "$file.prom" ||
        printf '%s %s %s\n' "$stamp" "$addr" "$port" >> "$E/missed-scrapes.txt"
    done
  done
}
(while true; do scrape; sleep 5; done) &
SCRAPER=$!
lab status | tee "$E/initial.json"
```

Repeat `lab status` until events are positive and files still remain. Expect nine reachable endpoints with `trailgrep_node_ready` equal to 1. An unauthenticated GET to `/metrics` must return 401. Check `/readyz` for readiness and `/healthz` for liveness. Stop after five minutes if a node cannot join.

```bash
lab clients
sleep 30
wc -l "$E"/client*.jsonl
```

Confirm both files grow and every reader's request counters advance. For longer tests copy the [Prometheus example](../../deploy/monitoring/prometheus.yml), [rules](../../deploy/monitoring/trailgrep.rules.yml) and [Grafana dashboard](../../deploy/monitoring/trailgrep.grafana.json) into your lab installation. Configure three reader and six writer targets, a TLS CA file and a credentials file containing only the token. For a CLI-only lab, omit the planner scrape job and the planner clause of the role-availability rule in the lab copy. Otherwise the missing planner will generate a false alert. Validate the deployed copy with `promtool check config` and `promtool check rules`. In the original monitoring directory, run `promtool test rules alerts.test.yml` to test all 20 alerts against synthetic failures and a healthy fleet. Short faults may end before an alert's hold time.

## 7. Kill readers and writers together, twice

Run on A after the application has been up for at least ten seconds. Docker's [restart policy](https://docs.docker.com/engine/containers/start-containers-automatically/) is the supervisor. The driver signals the verified application child of Docker's init inside each labeled test container. It never starts a node in the crash step. Recovery must appear in the restart counters, even if a quick restart escaped the polling loop.

```bash
fault() {
  local target=$1 ip=$2 start end attempt port ok
  lab status > "$E/before-$target.json"
  python3 - "$E/before-$target.json" <<'PY'
import json, sys
s = json.load(open(sys.argv[1]))
assert 0 < s["events"] < 19392070 and s["left"] > 0, "must crash during ingestion"
PY
  remote "$target" inspect > "$E/$target.before"
  start=$(date +%s)
  remote "$target" crash
  sleep 35
  end=$(date +%s)
  printf '%s %s\n' "$start" "$end" > "$E/$target.window"
  for attempt in $(seq 1 25); do
    ok=1
    for port in 8291 8292 8293; do
      curl --noproxy '*' -fsS --max-time 2 --cacert "$L/ca.crt" \
        "https://$ip:$port/readyz" >/dev/null || ok=0
    done
    if [ "$ok" -eq 1 ]; then break; fi
    sleep 5
  done
  test "$ok" -eq 1
  remote "$target" inspect > "$E/$target.after"
  python3 - "$E/$target.before" "$E/$target.after" <<'PY'
import re, sys
def counts(path):
    lines = open(path).read().splitlines()
    assert len(lines) == 3 and all(" running " in line for line in lines)
    return {s.split()[0]: int(re.search(r"restarts=(\d+)", s)[1]) for s in lines}
a, b = map(counts, sys.argv[1:])
assert a.keys() == b.keys() and all(b[k] > a[k] for k in a), "automatic restart unproven"
PY
  lab status | tee "$E/after-$target.json"
}
fault b 10.42.0.12
sleep 30
fault c 10.42.0.13
```

Substitute the actual IPs. Verify event counts advance without resets. The 35-second interval is an observation window. Use the monitoring data for actual downtime. A fast restart alone does not establish lease takeover after VM loss.

## 8. Audit before and after compaction

Use the first observed completion time on A. Record polling latency as uncertainty. Stop the run if the deadline expires. If an earlier command failed, preserve partial evidence and restart with a new run ID.

```bash
deadline=$((SECONDS+7200))
while [ "$SECONDS" -lt "$deadline" ]; do
  lab status > "$E/status.json"
  if python3 - "$E/status.json" <<'PY'
import json, sys
s = json.load(open(sys.argv[1]))
print({k: s[k] for k in ("done","events","left","failed","partial")})
sys.exit(0 if s["done"] == 200 and s["events"] == 19392070
             and not any(s[k] for k in ("left","failed","partial")) else 1)
PY
  then date +%s > "$E/complete"; break; fi
  sleep 5
done
test -s "$E/complete"
sleep 180
lab stop-writers
remote b stop-writers
remote c stop-writers
lab replay | tee "$E/replay.json"
lab deep | tee "$E/deep-before.json"
lab audit | tee "$E/audit-before.json"
lab compact | tee "$E/compact.json"
lab deep | tee "$E/deep-after.json"
lab audit | tee "$E/audit-after.json"
lab stop-clients
kill "$SCRAPER"
wait "$SCRAPER" || true
read -r B0 B1 < "$E/b.window"
read -r C0 C1 < "$E/c.window"
for phase in before after; do
  python3 -m bench.harness.cloud_check --oracle "$E/oracle" \
    --logs "$E/client1.jsonl" "$E/client2.jsonl" --complete "$(cat "$E/complete")" \
    --failure "$B0" "$B1" --failure "$C0" "$C1" --audit "$E/audit-$phase.json" \
    --out "$E/verdict-$phase.json"
done
```

Require both verdicts to pass. Independently require zero replayed events and objects, no unresolved receipts and identical event totals in both audits. Verify the replay separately because the client checker consumes only the oracle, queries, intervals and audit. If the logs show too few complete query cycles, repeat with a longer post-ingest hold. A pass requires the final count and repeated stable ID and word pages from both clients. Never repair the index or reset checkpoints to turn a failed test into a pass.

## 9. Run the remaining faults on fresh prefixes

Repeat steps 4 through 8 for each fault, preserving the input and recreating only the per-run evidence directory and index. Change the run ID on all hosts, issue fresh credentials if needed and check clocks. Use only hosts dedicated to the current exercise. Save the start and end times from A. For a different kind of fault, replace the two `--failure` arguments with the observed windows. For a control run omit them. Require independent proof of the fault in addition to the client verdict.

| Exercise | Procedure | Required result |
|---|---|---|
| VM stops responding | While B owns work, stop B through the cloud console for 90 seconds. Keep A and C alive. Confirm files complete while B is absent, then start B once. | No manual application restart. Check missed scrapes, lost ownership, takeover after lease expiry and new start times. VM replacement itself needs cloud automation. |
| Frozen processes | On B pause this run's reader and first writer with Docker pause for 75 seconds. Unpause both even if checks fail. | Work moves elsewhere, the resumed writer cannot publish with stale ownership, no skipped or repeated input. |
| CPU saturation | Record the original limits. Temporarily reduce the targeted reader and writer CPU quotas to 0.25 cores via Docker update under concurrent traffic. Restore 4 and 2 cores after 60 seconds. | Check quota-relative CPU, throttle time, readiness, queueing and overload counters. A busy core alone must not force a restart. |
| Memory pressure | In a separate disposable run reduce one node's memory limit below its working set and restore it after 30 seconds. Keep a second shell available to restore the original limit. | Record the actual cgroup OOM counter or exit status. No OOM evidence means the exercise was inconclusive. Check bounded retries and automatic restart. |
| Disk pressure | In a fresh run raise `TRAILGREP_INGEST_MIN_FREE_BYTES` in B's Docker environment file above actual free bytes. Recreate B's writers with the normal value after verifying refusal. | B defers new work before exhaustion. Others finish the job. This tests the low-space guard. For OS write errors use a disposable small volume, never fill the host root disk. |
| Connectivity loss | Temporarily deny only B's route to the test bucket or B's reader traffic through a scoped lab firewall rule. Set an automatic rollback and keep the administration route open. | Other nodes continue, timeouts and retry counters increase, ownership and readiness recover after rule removal. |
| Total storage outage | On a separate prefix interrupt all access to the test store for longer than the request deadline. Restore it once. | Bounded explicit errors are expected. Never return a successful empty or incomplete result. Require full recovery and a clean audit. Keep this separate from the zero-error availability rounds. |
| Corruption and restore | Rehearse the [offline recovery drill](../../docs/site/operations/backup-and-restore.md) with `PYTHONPATH=src python3 -m bench.harness.restore_drill`. Inject damage only into the drill's disposable copies. | Reject the damaged archive, segment and checkpoint. Recover the exact event inventory and replay zero. This is a local recovery test. |
| Resource retention | Run `PYTHONPATH=src python3 -m bench.harness.soak --out /srv/tg-lab/soak-unique --duration-seconds 28800` on an idle lab host with a fresh output directory. Also leave the distributed readers serving traffic for eight hours in a separate run. | Require a completed report, no violations and stable idle memory, process handles, threads and scratch storage. Record distributed metrics separately. |

If a cloud firewall is stateful, an existing connection can remain established. Confirm actual impairment through measurements. Never report a proposed fault as observed. For a lost SSH session, reconnect and re-create the shell functions and variables in step 5. Inspect the lab before resuming. Do not blindly repeat a partially completed start or crash.

### Reproduce disk exhaustion on an isolated scratch filesystem

Run on A from the repository root. The container has no network and a read-only checkout. It deliberately fills its own disposable 32 MiB RAM filesystem. A guard refuses other sizes and existing contents. It then leaves a small reserve for bookkeeping and checks that the next batch waits until the space is released.

```bash
IMAGE=$(python3 -c 'import json; print(json.load(open("/srv/tg-lab/lab.json"))["image"])')
docker run --rm --pull=never --network none --no-healthcheck --memory 512m \
  --tmpfs /tg-test-disk:rw,size=32m,mode=1777 -v "$PWD:/work:ro" -w /work \
  -e PYTHONPATH=/work -e TRAILGREP_CHUNK_NATIVE=require --entrypoint python \
  "$IMAGE" -m bench.harness.disk_pressure
```

Require `enospc=true`, `paused=0`, `resumed=100`, `replay=0`, `final=200` and `held=0`. This checks admission and recovery at low disk space. A disk losing acknowledged writes is a different failure.

## 10. Report performance and clean up

- Save revision, image ID, region, zone placement, VM sizes, runtime settings, timestamps, actual fault durations, all return codes, the two verdicts, both audits, deep checks, replay output and redacted incident notes. Do not copy secret files, full request URLs or Docker environments.
- Separate cold, warm, mixed-ingest and recovery windows. Report achieved queries per second and p50, p95 and p99 from the client logs. The two default clients sleep between queries. This measures their observed rate. For a throughput sweep, run a clean prefix for each concurrency, change one variable at a time and record errors alongside speed.
- Compute ingestion events/s as the verified event count divided by wall time from the first writer start to completion. Divide 23,892,234,520 by the same duration for raw bytes/s. Use writer batch duration histogram deltas for approximate write percentiles. Never divide the total duration by events and label it write p95.
- Count all current objects under the run's index prefix, including checkpoints and historical segment objects pending cleanup. Record bytes immediately after ingest, after compaction and after the configured grace period and cleanup. Separate live segment bytes from temporary objects, object versions, soft-deleted data, cache disks and the original 2,509,185,597 gzip bytes. Report index overhead against both compressed and uncompressed denominators. Provider inventory or billing may lag the test.
- Use the [regression comparator](regression.md) for the matched local benchmark JSON files. The cloud verdict schema is different. For cloud runs compare the same query suite and stages across identical VMs, report all repetitions and calculate median deltas. A performance failure remains open even with perfect correctness.

When evidence is secure, stop any remaining client, writer and reader containers. The normal successful path already stopped clients and writers.

```bash
lab stop-reader
remote b stop-reader
remote c stop-reader
lab remove
remote b remove
remote c remove
```

Removal checks the run label and refuses running containers. If a startup failed before creating all roles, inspect only names beginning with the exact run ID and remove only confirmed, stopped lab containers. Export sanitized evidence first. Delete only the disposable prefix or dedicated test bucket after review, including versions if permitted. Revoke the Azure SAS or delegation key as appropriate, remove the AWS instance profile or expire test sessions, or disable and delete the GCS HMAC key. Destroy the three lab VMs, their disks, endpoints and temporary firewall rules. Check for retained billable versions, snapshots and network resources.
