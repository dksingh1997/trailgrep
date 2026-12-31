# Test Trailgrep on three VMs with Azure Blob, Amazon S3 or Google Cloud Storage

**Start here** → [Azure VMs and Blob](#azure-vms-and-azure-blob-storage) · [EC2 and S3](#aws-ec2-and-amazon-s3) · [Compute Engine and Cloud Storage](#google-compute-engine-and-cloud-storage) · [Host bootstrap](#bootstrap-the-three-ubuntu-hosts) · [Build](#3-build-once-and-distribute-the-exact-same-revision) · [Crash tests](#7-kill-readers-and-writers-together-twice) · [Cleanup](#10-report-performance-and-clean-up)

**Scope of validation.** The nine-node layout, TLS, credential checks, staging, crash recovery and audits were rehearsed on one local Docker host using a private bridge and SeaweedFS. The provider provisioning steps below still require a live trial. See the [local results](../results/single-tenant-p0-validation.md) for comparison. This deploys the engine test fleet. A public UI, an application load balancer and multi-tenant hosting are outside this test.

Use this runbook for one tenant on the built-in chunk engine. Run one cloud at a time in a dedicated test account. Budget for three VMs, disks, object requests, storage, inter-zone traffic and the test's duration. No step needs a company network, a production credential or an existing log bucket. The driver can start and remove labeled test containers. It cannot provision VMs or delete a cloud bucket.

### Execution order

| Run in this order | Where | Keep or check before continuing |
|---|---|---|
| [1. Acceptance criteria](#1-define-a-pass-before-starting) and [2. Provision](#2-provision-one-of-these-three-environments) | Workstation and one provider console | Three private IPs, one dedicated bucket or container, one private storage file, verified SSH routes |
| [3. Build](#3-build-once-and-distribute-the-exact-same-revision) and [4. Trust](#4-configure-mutual-trust-credentials-and-evidence-directories) | Workstation, then all VMs | Same image ID, unique run ID, correct role on each VM, three successful conditional-write probes |
| [5. Stage](#5-prepare-the-24-gb-input-on-a) | Workstation, then A | Complete 200-file oracle and independent source readback |
| [6. Start](#6-start-the-fleet-and-capture-monitoring) and [7. Crash](#7-kill-readers-and-writers-together-twice) | Keep one Bash session on A | Nine healthy endpoints, two growing client logs, live writes, two recorded restart windows |
| [8. Audit](#8-audit-before-and-after-compaction) | A | Zero replay, two complete deep checks, two source audits, two passing client verdicts, storage inventories |
| [10. Report and clean up](#10-report-performance-and-clean-up) | A and provider console | Export sanitized evidence before teardown. For [additional faults](#9-run-the-remaining-faults-on-fresh-prefixes), clear the previous containers and use a new prefix before repeating. |

Use the initial round for simultaneous application crashes. The VM power, CPU and other fault variations in step 9 are separate experiments. Run one at a time. Avoid changing hardware, workload and fault type together.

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

Restrict SSH to the administration path and the optional controller route described below. Allow TCP 8291, 8292 and 8293 only from the three lab addresses. Do not expose them publicly. Permit DNS, clock synchronization and HTTPS to the selected storage service and approved build sources. Check NTP on each host with `timedatectl show -p NTPSynchronized`. Keep A available because it owns the evidence and the test clients. This validates distributed engine reads and writes. UI authentication, a redundant API and SQLite failover require separate tests.

### Who does what

Use an administrator workstation with Bash, Git, Python 3, OpenSSL 3 and SSH. The workstation needs a route to the private addresses through a VPN or bastion. The commands assume a dedicated non-root Ubuntu account with sudo on each machine. Only the cloud operator provisions infrastructure and issues credentials. Trailgrep never needs permission to create VMs, change IAM or delete a bucket.

1. Choose **one** of the three paths below. Record the cloud account or project, region, zones, host names, private IPs, storage name and teardown deadline. Use a fresh, dedicated storage destination for this exercise. Keep the secrets in separate private files.
2. Permit inbound TCP 8291–8293 only from A, B and C. Permit inbound TCP 22 from your administration path. For the automated path, also allow SSH from A's private IP to B and C. Keep SSH closed to the internet. Enable DNS, NTP, HTTPS to storage, the package repositories and the image build dependencies. A storage endpoint alone cannot download Ubuntu packages or build the image.
3. Use static private IPs or reserve the assigned addresses for the duration. The examples below use the same subnet for simplicity. When deploying across AWS availability zones, use **one subnet per zone** with distinct ranges. Collect the real addresses before generating the SSH configuration, certificates and lab files.
4. Finish the [host bootstrap](#bootstrap-the-three-ubuntu-hosts) and then follow steps 3–10 once per cloud. Start a new run with new storage and credentials when switching providers. Do not reuse an old cloud's SSH aliases or IP certificates.

### Azure VMs and Azure Blob Storage

These steps use Azure Portal to create infrastructure and Azure CLI on a protected administration machine to issue the credential.

1. In **Resource groups**, create a lab-only group. In **Virtual networks**, create a regional VNet, for example `10.42.0.0/16`, with subnet `10.42.0.0/24`. Attach a network security group to the subnet. Add the inbound rules above at higher priority than the default VNet allowances. In a shared VNet explicitly deny other sources on these ports after the lab allows. Configure a working outbound path for package installation.
2. In **Virtual machines**, create A, B and C using Ubuntu 24.04 LTS x64, SSH public-key authentication, no public IP and the same VM size. Choose a size meeting the capacities above and an OS disk with enough free space for Docker and the input, for example a 128 GiB SSD. On each NIC record the primary private address. Reserve it in the NIC IP configuration. Use separate zones where available.
3. In **Storage accounts**, create a fresh standard general-purpose v2 account in that region. Require secure transfer, disable anonymous blob access and leave hierarchical namespace off for this exercise. Under **Networking** select access from selected networks and add the lab subnet with the Microsoft.Storage service endpoint. Allow the credential issuer a protected network path as well. An alternative is a private endpoint for the blob service with private DNS configured for all three VMs. See [Azure's network rules](https://learn.microsoft.com/en-us/azure/storage/common/storage-network-security-virtual-networks).
4. Under **Data storage → Containers**, create a private container such as `tglabtest`. Give the operator issuing the SAS the required [blob data access](https://learn.microsoft.com/en-us/azure/storage/blobs/assign-azure-role-data-access) and permission to generate a user delegation key at storage-account scope. Grant Storage Blob Data Contributor only on the dedicated container and Storage Blob Delegator on the account. Keep the two scopes separate. Wait for the role to propagate. Do not give the VMs the operator's account key.
5. On the protected administration machine, sign in to the intended subscription. Confirm the subscription locally. Use the following Bash block in a private directory outside Git. Set the real account and container first. The file contains a credential and must never be printed, checked in or attached to evidence. The expiry below allows one 24 GB test and an eight-hour hold. Renew it before any repeat that would exceed its lifetime.

```bash
set -euo pipefail
set +x
umask 077
: "${ACCOUNT:?Set the dedicated storage account name}"
: "${CONTAINER:?Set the private test container name}"
expiry=$(python3 -c 'import datetime as d; print((d.datetime.now(d.timezone.utc)+d.timedelta(hours=16)).strftime("%Y-%m-%dT%H:%MZ"))')
sas=$(az storage container generate-sas --as-user --auth-mode login \
  --account-name "$ACCOUNT" --name "$CONTAINER" --permissions rwdl \
  --https-only --expiry "$expiry" --output tsv --only-show-errors)
test -n "$sas"
printf 'TRAILGREP_AZURE_STORAGE_ACCOUNT=%s\nTRAILGREP_AZURE_SAS_TOKEN=%s\n' \
  "$ACCOUNT" "${sas#\?}" > storage.env
unset sas
```

Use `az://tglabtest` for a container called `tglabtest`. The account name is a separate setting. Keep the SAS query string out of the URL. This grants the container operations required for lists, range reads, conditional creation, updates and deletion. See [user delegation SAS](https://learn.microsoft.com/en-us/azure/storage/blobs/storage-blob-user-delegation-sas-create-cli) and [conditional blob writes](https://learn.microsoft.com/en-us/azure/storage/blobs/concurrency-manage). A 403 often points to an expired SAS, the wrong account or network restrictions. Check both identity and the network rule from the VM subnet.

### AWS EC2 and Amazon S3

1. In the **VPC** console, create or select a dedicated VPC with DNS resolution enabled. Create private subnets and record their route tables. Example ranges for three zones are `10.42.1.0/24`, `10.42.2.0/24` and `10.42.3.0/24`. Provide controlled outbound access for packages. Create a lab security group with the internal port and SSH rules above. A security group can reference itself for internal traffic if only the three test instances use it.
2. In **S3**, create an empty general purpose bucket in the same region with Block Public Access enabled, ACLs disabled and default server-side encryption. Use a unique DNS-compatible name without dots. For this example use S3-managed encryption. With a customer-managed KMS key, authorize the test role in the key policy as well as IAM.
3. In **VPC → Endpoints**, create a [gateway endpoint for S3](https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-s3.html) for that region. Associate **all** route tables used by the lab subnets. If the endpoint policy is restricted, allow the bucket, object paths and operations in the role policy. A gateway endpoint does not provide general internet access.
4. In **IAM → Roles**, create an [EC2 service role](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/iam-roles-for-amazon-ec2.html) trusted by EC2. Attach an inline policy like the following. Replace both occurrences of `YOUR-LAB-BUCKET`. This policy permits fresh `tg-` runs in a dedicated test bucket. In shared environments substitute one exact run prefix. The workload needs access to the raw, probes and index subdirectories.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::YOUR-LAB-BUCKET",
      "Condition": {"StringLike": {"s3:prefix": "tg-*/*"}}
    },
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
      "Resource": "arn:aws:s3:::YOUR-LAB-BUCKET/tg-*/*"
    }
  ]
}
```

5. In **EC2 → Launch instances**, create three private Ubuntu 24.04 x86-64 instances of the selected size with encrypted SSDs, the lab security group, the SSH key pair and the instance profile. Disable public IPv4 assignment. Require IMDSv2. For the default Docker bridge, start with a metadata response hop limit of 2 on these dedicated machines. See [EC2 metadata options](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html). Record the private addresses. Never expose the metadata service via a public proxy.
6. Use `s3://your-unique-lab-bucket`. Save the actual bucket region in a private file called `storage.env`. With the instance profile this file needs only the region.

```text
AWS_REGION=us-east-1
```

The probe runs **inside the same image** as the workload. If it cannot obtain credentials, verify the instance profile, metadata settings and reachability from Docker. If it can read but cannot list or conditionally create objects, check the IAM prefix, endpoint and bucket policies. Review [S3 conditional writes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html). As an alternative, private `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN` settings work with expiring STS credentials. These environment values cannot refresh themselves.

### Google Compute Engine and Cloud Storage

1. In a dedicated project, select the billing account and enable the Compute Engine and Cloud Storage APIs. In **VPC network** create a custom VPC and regional subnet such as `10.42.0.0/24`. Enable [Private Google Access](https://cloud.google.com/vpc/docs/configure-private-google-access) on the subnet. Provide Cloud NAT or an approved equivalent for non-Google build and package traffic.
2. Scope ingress rules to a dedicated network tag such as `tg-lab`. Allow 8291–8293 only from the three reserved internal IPs and SSH from the administration path plus A to B and C. In **Compute Engine → VM instances**, create three Ubuntu 24.04 x86-64 VMs with that tag, one per zone where available, matching CPU, RAM and disk capacity. Choose no external IPv4 address. Record the internal addresses and confirm the SSH username for every VM.
3. In **Cloud Storage → Buckets**, create a unique regional, standard storage bucket in the test region. Enable uniform bucket-level access and public access prevention. In **IAM & Admin → Service Accounts**, create an identity solely for this test without a project-wide role. Create a custom role with only `storage.objects.get`, `storage.objects.list`, `storage.objects.create` and `storage.objects.delete`. On the bucket's **Permissions** tab grant this role only to the dedicated test account on this bucket. Conditional overwrites use create and delete. Keep IAM, ACL and bucket management permissions with the operator.
4. In **Cloud Storage → Settings → Interoperability**, create a temporary [HMAC key for this service account](https://cloud.google.com/storage/docs/authentication/managing-hmackeys). Capture the secret once in the protected file and wait for the key to be active. The Trailgrep adapter uses the XML API with HMAC and generation preconditions. A JSON service-account key or VM identity alone cannot authenticate this adapter. If the organization prohibits HMAC keys, stop and record the incompatibility.
5. Use `gs://your-unique-lab-bucket`. Save the two literal values in a private file called `storage.env`.

```text
TRAILGREP_GCS_HMAC_ACCESS_ID=replace-with-access-id
TRAILGREP_GCS_HMAC_SECRET=replace-with-hmac-secret
```

If the probe fails, verify the exact service account, active key, bucket grant, DNS and egress to Cloud Storage. Confirm the [interoperability requirements](https://cloud.google.com/storage/docs/interoperability). An endpoint that silently accepts conflicting writes is a hard failure.

### Bootstrap the three Ubuntu hosts

On the administration machine, configure SSH aliases for the actual private addresses. Use a verified route and host keys. This sample belongs in the operator's SSH configuration. Set the real account name and key path. Add a `ProxyJump` line for your bastion if needed.

```text
Host tg-a
    HostName 10.42.0.11
Host tg-b
    HostName 10.42.0.12
Host tg-c
    HostName 10.42.0.13
Host tg-a tg-b tg-c
    User ubuntu
    IdentityFile ~/.ssh/tg-lab
    IdentitiesOnly yes
    StrictHostKeyChecking yes
```

Verify the host key fingerprints against an independent VM console or provisioning record before first login. On each **fresh** VM install [Docker Engine and Buildx for Ubuntu](https://docs.docker.com/engine/install/ubuntu/) and the following tools. If your base image already supplies Docker, verify it instead of replacing its installation. The Docker group grants root-equivalent access. Only use it for the trusted lab operator.

```bash
sudo apt-get update
sudo apt-get install -y ca-certificates curl openssl python3 python3-yaml tar rsync openssh-client iproute2
sudo systemctl enable --now docker
sudo usermod -aG docker "$(id -un)"
```

Log out and reconnect. On the administration machine run this preflight before copying any storage credentials. Resolve failures before continuing. For example, correct a clock that is out of sync before debugging a signed request. Docker and the test directories both need adequate free space.

```bash
set -euo pipefail
for vm in tg-a tg-b tg-c; do
  ssh -o BatchMode=yes "$vm" 'bash -se' <<'HOST'
set -euo pipefail
test "$(uname -m)" = x86_64
test "$(timedatectl show -p NTPSynchronized --value)" = yes
python3 -c 'import sys,yaml; assert sys.version_info >= (3,10)'
docker version --format '{{.Server.Version}}'
docker buildx version
nproc
free -h
df -h /srv /var/lib/docker
sudo -n true
if ss -ltnH | grep -Eq ":(8291|8292|8293)[[:space:]]"; then
  echo 'A lab port is already occupied' >&2
  exit 1
fi
HOST
done
```

For the automated path, A also needs a verified SSH connection to B and C. Use a dedicated short-lived SSH identity on A, with its public key authorized only on B and C from A's address. Never copy your workstation private key to A. Put the `tg-b` and `tg-c` aliases on A and run `ssh -o BatchMode=yes tg-b true` and `ssh -o BatchMode=yes tg-c true` **from A**. If direct SSH is prohibited, have the administration machine run each remote command on the indicated host. Preserve the timing and the before/after outputs on A.

In every environment, isolate the entire run prefix. Do not configure storage lifecycle deletion during the exercise. Object versioning and soft deletion may retain additional billable bytes. Never put credentials, account keys, SAS parameters or signed URLs in the store URL, a shell history, logs or the source tree.

## 3. Build once and distribute the exact same revision

From the repository root on the machine that holds the **local** Git branch, run the following commands. No push is required. Set up SSH aliases `tg-a`, `tg-b` and `tg-c` for the three VMs. Require verified SSH host keys. Each host needs Docker Engine with its daemon enabled at boot, Python 3.10 or newer, Bash, PyYAML, OpenSSL, curl, tar and a trusted operator with Docker access. Docker administration is privileged. Do not share the hosts with untrusted users.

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

From the repository root on the administration machine, set these values before the certificate block. Keep this Bash session open through the transfer. The file path must be absolute and outside the repository. Point `STORAGE_FILE` at the file you created in step 2. Set the correct addresses and store for the selected provider. Record the generated run ID. Switching providers requires a new run ID and different credentials.

```bash
set -euo pipefail
set +x
umask 077
STORAGE_FILE="$HOME/tg-private/storage.env"
test -s "$STORAGE_FILE"
chmod 600 "$STORAGE_FILE"
STORE=az://tglabtest
IP_A=10.42.0.11
IP_B=10.42.0.12
IP_C=10.42.0.13
REV=$(git rev-parse HEAD)
RUN="tg-$(date -u +%Y%m%d%H%M%S)-$(openssl rand -hex 3)"
printf 'Engine %s, run %s\n' "$REV" "$RUN"
```

The same `STORE` value on A, B and C must be a root such as `az://tglabtest`, `s3://your-lab-bucket` or `gs://your-lab-bucket`. No account name, paths, query parameters or credentials belong after the root. The driver appends the run ID and `raw`, `index` or `probes` as appropriate.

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
for pair in "a:$IP_A" "b:$IP_B" "c:$IP_C"; do
  host=${pair%%:*}
  addr=${pair#*:}
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$addr" -keyout "$host.key" -out "$host.csr"
  printf 'subjectAltName=IP:%s\nextendedKeyUsage=serverAuth\n' "$addr" > "$host.ext"
  openssl x509 -req -in "$host.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -days 7 -extfile "$host.ext" -out "$host.crt"
  openssl verify -CAfile ca.crt -verify_ip "$addr" "$host.crt"
  scp "$host.key" "tg-$host:/srv/tg-lab/node.key.new"
  ssh "tg-$host" 'mv -f /srv/tg-lab/node.key.new /srv/tg-lab/node.key'
  scp "$host.crt" "tg-$host:/srv/tg-lab/node.crt"
  scp ca.crt signing.env metrics.env "tg-$host:/srv/tg-lab/"
done
```

In that same protected shell, generate the three configurations from the same inputs. Run this only after removing the previous round's containers with the previous lab configuration. Changing the run ID first would make the old containers harder to identify. Keep the previous evidence directory.

```bash
for host in a b c; do
  python3 - "$RUN" "$host" "$STORE" "$REV" "$IP_A" "$IP_B" "$IP_C" > "$host.json" <<'PY'
import ipaddress, json, re, sys
run, host, store, rev, *addresses = sys.argv[1:]
if not re.fullmatch(r"(az|s3|gs)://[a-z0-9][a-z0-9.-]+", store):
    raise SystemExit("Expected a bucket or container root")
if len(set(addresses)) != 3 or not all(ipaddress.IPv4Address(a).is_private for a in addresses):
    raise SystemExit("Expected three distinct private IPv4 addresses")
print(json.dumps(dict(run=run, vm=host, store=store, image="trailgrep-lab:"+rev,
                      hosts=dict(zip("abc",addresses))), indent=2))
PY
  scp "$host.json" "tg-$host:/srv/tg-lab/lab.json"
  scp "$STORAGE_FILE" "tg-$host:/srv/tg-lab/storage.env"
done
```

The generated files have the following shape. This example is for A. B and C must have their own `vm` value. Do not overwrite generated files with these example values.

```json
{
  "run": "tg-20261228-001",
  "vm": "a",
  "hosts": {"a": "10.42.0.11", "b": "10.42.0.12", "c": "10.42.0.13"},
  "image": "trailgrep-lab:abcdef123456",
  "store": "az://tglabtest"
}
```

Store only literal `NAME=value` lines in `storage.env`. Do not use shell quotes or `export`. Never enable shell tracing, print an env file or capture a complete container inspect dump.

Run on all three VMs. Keep evidence writable by the image user, UID 10001. Commands below assume the operator also belongs to the evidence directory group. Use the same operator account throughout. Start fresh on each host and stop on a pre-existing evidence directory. For an attempted setup that failed only at the probe, repeat just the probe after correcting the cause.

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
test ! -e "/srv/tg-lab/$RUN"
sudo install -d -m 2770 -o 10001 -g "$(id -g)" "/srv/tg-lab/$RUN"
cd /opt/tg-lab/current
python3 -m bench.harness.three_vm probe | tee "/srv/tg-lab/$RUN/probe.json"
```

Expect `ok=true`, four competitors and exactly one winner. This exercises conditional create, read with tag, range read, listing, compare-and-swap, stale-write rejection and cleanup. **Stop if any VM fails the probe.** Verify credentials, clock, TLS roots and networking. Never replace conditional writes with unconditional writes. A signed request reaching a storage endpoint is insufficient proof of safe concurrency.

## 5. Prepare the 24 GB input on A

Copy the source only to A. From the administration workstation, point `RAW` at the local directory **containing** the ten copy directories. This command creates a new destination and never deletes the remote source.

```bash
set -euo pipefail
: "${RAW:?Set RAW to the prepared local input directory}"
test -d "$RAW/copy-00"
test "$(find "$RAW" -type f -name '*.gz' | wc -l)" -eq 200
ssh tg-a 'mkdir -m 0700 /srv/tg-lab/raw'
rsync -a --no-owner --no-group "$RAW/" tg-a:/srv/tg-lab/raw/
```

Alternatively supply the original ten-copy data tree under `/srv/tg-lab/raw`. Use an authorized copy of the benchmark input. Keep it outside the checkout. The expected structure is `raw/copy-00/flaws_cloudtrail00.json.gz` through `raw/copy-09/...`. If starting from the 20 base gzip files instead, create the tree on A with the existing multiplier. Run only on a fresh destination.

```bash
cd /opt/tg-lab/current
PYTHONPATH=src python3 -m bench.harness.cluster multiply \
  --from /srv/tg-lab/original-20 --to /srv/tg-lab/raw --copies 10 --processes 4
```

Regeneration can change compressed bytes because gzip metadata and compressor versions vary. Use the same prepared files for every measured run. Record any different compressed total and do not label it a byte-identical reference run.

Use a newly opened shell on A and the following helpers. On B and C use the same `cd`, `set` and `lab` function. For automation, the remote function below assumes A has a secure SSH route to B and C with verified aliases. If SSH is only available from a bastion, run the indicated remote steps in separate terminals and timestamp the events on A.

```bash
set -euo pipefail
cd /opt/tg-lab/current
lab() { python3 -m bench.harness.three_vm "$@"; }
remote() { ssh "tg-$1" "cd /opt/tg-lab/current && python3 -m bench.harness.three_vm $2"; }
RUN=$(python3 -c 'import json; print(json.load(open("/srv/tg-lab/lab.json"))["run"])')
E=/srv/tg-lab/$RUN
test "$(find /srv/tg-lab/raw -type f -name '*.gz' | wc -l)" -eq 200
sudo chown -R 10001:"$(id -g)" /srv/tg-lab/raw
sudo chmod -R u+rX,g+rX,o-rwx /srv/tg-lab/raw
sudo chmod g+rx /srv/tg-lab/raw
lab prepare | tee "$E/prepare.log"
lab stage | tee "$E/stage.json"
lab verify | tee "$E/source-check.json"
```

Verify the exact totals from step 1, including `verified_files=200`. Stage can resume if interrupted. It refuses to overwrite mismatched files. Stage and verify each read back approximately 2.51 GB. Keep the independent oracle and full local input intact until the last audit finishes. Do not reuse a run whose index already contains data.

## 6. Start the fleet and capture monitoring

Run on A. A successful query can use local fallback, so collect per-node measurements. Keep failed endpoints in the inventory. The header file stays outside evidence and avoids putting the token on the command line.

```bash
date +%s > "$E/start"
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
```

Wait for all nine endpoints, require a 401 on an unauthenticated scrape and verify that there is still work to interrupt. Run in the same Bash session on A. These calls use certificate validation and have a five-minute overall startup budget. A writer that is alive but refusing new work can legitimately fail readiness during resource pressure. Investigate the reason before starting the fault timer.

```bash
check_nodes() {
  local addr port url
  for addr in "${IPS[@]}"; do
    for port in 8291 8292 8293; do
      url="https://$addr:$port"
      for path in healthz readyz; do
        curl -fsS --max-time 3 --noproxy '*' --cacert "$L/ca.crt" \
          "$url/$path" >/dev/null || return 1
      done
      test "$(curl -sS --max-time 3 --noproxy '*' --cacert "$L/ca.crt" \
        -o /dev/null -w '%{http_code}' "$url/metrics")" = 401 || return 1
      curl -fsS --max-time 3 --noproxy '*' --cacert "$L/ca.crt" \
        -H "@$L/scrape.header" "$url/metrics" -o "$E/ready-$addr-$port.prom" || return 1
      grep -Eq '^trailgrep_node_ready(\{[^}]*\})? +1(\.0+)?$' \
        "$E/ready-$addr-$port.prom" || return 1
    done
  done
}
test "${#IPS[@]}" -eq 3
limit=$((SECONDS+300))
until check_nodes; do
  test "$SECONDS" -lt "$limit" || { echo 'Node checks timed out' >&2; exit 1; }
  sleep 5
done
while true; do
  lab status > "$E/initial.json"
  state=$(python3 - "$E/initial.json" <<'PY'
import json, sys
s = json.load(open(sys.argv[1]))
print("stop" if s["failed"] or not s["left"] else "ready" if s["events"] else "wait")
PY
  )
  if [ "$state" = ready ]; then break; fi
  test "$state" = wait && test "$SECONDS" -lt "$limit" || {
    echo 'No live ingest window. Inspect initial.json and restart with a new run.' >&2
    exit 1
  }
  sleep 5
done
```

```bash
lab clients
sleep 30
wc -l "$E"/client*.jsonl
```

Confirm both files grow and every reader's request counters advance. For longer tests copy the [Prometheus example](../../deploy/monitoring/prometheus.yml), [rules](../../deploy/monitoring/trailgrep.rules.yml) and [Grafana dashboard](../../deploy/monitoring/trailgrep.grafana.json) into your lab installation. Configure three reader and six writer targets, a TLS CA file and a credentials file containing only the token. Set the writer count in `TrailgrepInventoryMissing` to six. For a CLI-only lab, omit the planner scrape job and the planner clauses of both `TrailgrepRoleUnavailable` and `TrailgrepInventoryMissing` in the lab copy. Otherwise the missing planner will generate a false alert. Validate the deployed copy with `promtool check config` and `promtool check rules`. In the original monitoring directory, run `promtool test rules alerts.test.yml` to test each alert against synthetic failures and a healthy fleet. Short faults may end before an alert's hold time. Writer targets stop intentionally during the final audit. Keep those planned shutdown timestamps separate from unexpected missed scrapes.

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
    return {s.split()[0]: (int(re.search(r"restarts=(\d+)", s)[1]),
                           s.split("started=", 1)[1]) for s in lines}
a, b = map(counts, sys.argv[1:])
if len(a) != 3 or a.keys() != b.keys() or not all(
        b[k][0] == a[k][0]+1 and b[k][1] != a[k][1] for k in a):
    raise SystemExit("Expected exactly one automatic restart and a new start time per role")
PY
  lab status | tee "$E/after-$target.json"
}
host_ip() { python3 -c 'import json,sys;print(json.load(open("/srv/tg-lab/lab.json"))["hosts"][sys.argv[1]])' "$1"; }
fault b "$(host_ip b)"
sleep 30
fault c "$(host_ip c)"
```

The fault helper reads the addresses from the deployed configuration. Verify event counts advance without resets. The 35-second interval is an observation window. Use the monitoring data for actual downtime. A fast restart alone does not establish lease takeover after VM loss.

## 8. Audit before and after compaction

Measure storage from the same image using the provider adapter. This helper only lists objects in the current run's index prefix. It reports byte counts, never keys or URLs. The Bash function and variables stay on A for the remainder of the test. A count during a concurrent update is a sample. Use the quiescent post-maintenance measurement for comparison.

```bash
IMAGE=$(python3 -c 'import json; print(json.load(open("/srv/tg-lab/lab.json"))["image"])')
INDEX_URL=$(python3 -c 'import json; c=json.load(open("/srv/tg-lab/lab.json")); print(c["store"]+"/"+c["run"]+"/index")')
index_inventory() {
  docker run --rm -i --pull=never --no-healthcheck \
    --env-file /srv/tg-lab/storage.env --entrypoint python "$IMAGE" - "$INDEX_URL" <<'PY'
from collections import Counter
import json, sys
from trailgrep.objstore import open_store
sizes, counts = Counter(), Counter()
for obj in open_store(sys.argv[1]).list():
    kind = ("checkpoint" if "_ingest" in obj.key.split("/") else
            "segment" if obj.key.endswith(".tgs") else "other")
    sizes[kind] += obj.size
    counts[kind] += 1
if not counts["segment"]:
    raise SystemExit("No stored segment found")
print(json.dumps(dict(bytes=dict(sizes), objects=dict(counts), total=sum(sizes.values()))))
PY
}
```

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
index_inventory | tee "$E/inventory-complete.json"
sleep 180
date +%s > "$E/planned-writer-stop"
lab stop-writers
remote b stop-writers
remote c stop-writers
lab status | tee "$E/status.json"
lab replay | tee "$E/replay.json"
lab deep | tee "$E/deep-before.json"
lab audit | tee "$E/audit-before.json"
lab compact | tee "$E/compact.json"
index_inventory | tee "$E/inventory-postcompact.json"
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

Run the following final check on A. It reads only the saved JSON files. Run it after a successful crash round. For a round with other fault windows, set `windows` at the top of the script to the number of that round: `1` for a single fault, `0` for a [control round](#run-a-control-round-without-a-fault). The check requires that many windows in both verdicts, and a control verdict only when there are none. Keep explicit-error outage experiments separate.

```bash
python3 - "$E" <<'PY' | tee "$E/summary.json"
from pathlib import Path
import json, sys
e = Path(sys.argv[1])
def load(name):
    return json.loads((e / (name+".json")).read_text())
def require(ok, reason):
    if not ok:
        raise SystemExit(reason)
source = load("source-check")
n = 19392070
windows = 2  # failure windows of this round: 2 for the crash round, 1 for one fault, 0 for a control round
require(source["ok"] and source["verified_files"] == 200 and
        source["rows"] == n and source["raw_bytes"] == 23892234520, "Source check failed")
status = load("status")
require(status["done"] == 200 and status["events"] == n and
        all(status[k] == 0 for k in ("failed","partial","left","held")), "Final status incomplete")
replay = load("replay")
require(replay["ok"] and all(replay[k] == 0 for k in
        ("events","objects","failed","rejected","bad_records","changed")), "Replay did work")
for stage in ("before", "after"):
    deep, audit, result = [load(kind+"-"+stage) for kind in ("deep","audit","verdict")]
    require(deep["ok"] and deep["deep"] and len(deep["indexes"]) == 1, "Deep check failed")
    index = deep["indexes"][0]
    require(index["events"] == n and index["unresolved"] == 0, "Incomplete live view")
    require(audit["events"] == audit["expected"] == n and
            all(audit[k] == 0 for k in ("missing","extra","changed")), "Event mismatch")
    require(result["passed"] and len(result["clients"]) == 2 and
            len(result["failures"]) == windows and
            result.get("control", False) == (windows == 0) and
            result["counts"]["ok"] > 0, "Client checks failed")
duration = float((e/"complete").read_text()) - float((e/"start").read_text())
require(duration > 0, "Invalid timing")
size = load("inventory-postcompact")["total"]
print(json.dumps(dict(passed=True, events=n, seconds=duration, events_s=n/duration,
    raw_MB_s=source["raw_bytes"]/duration/1e6, search=result["overall"],
    postcompact_bytes=size, postcompact_pct_raw=100*size/source["raw_bytes"],
    postcompact_pct_gzip=100*size/source["gzip_bytes"]), indent=2))
PY
```

Expect `passed=true`. The summary reports **current bytes immediately after compaction**. They may include old segments still within the grace period. To measure stable retained bytes, stop the three readers as shown in step 10 after saving the results. With the lab's default 300-second grace period, wait at least 305 seconds after compaction. Only on this isolated, disposable prefix, run the following maintenance step on A with all clients and writers stopped. Keep the existing run ID until it finishes. It deletes eligible old segments under that test index. If you need to preserve the pre-cleanup state, take a snapshot or omit the sweep and label the result accordingly.

```bash
sleep 305
test "$INDEX_URL" = "$(python3 -c 'import json; c=json.load(open("/srv/tg-lab/lab.json")); print(c["store"]+"/"+c["run"]+"/index")')"
docker run --rm --pull=never --no-healthcheck --env-file /srv/tg-lab/storage.env \
  -v "$PWD/bench:/lab/bench:ro" -w /lab -e PYTHONPATH=/lab \
  -e TRAILGREP_CHUNK_NATIVE=require --entrypoint python "$IMAGE" \
  -m bench.harness.fleet_drills sweep --engine-url "$INDEX_URL" --index flaws \
  | tee "$E/live-after-sweep.json"
index_inventory | tee "$E/inventory-after-sweep.json"
lab deep | tee "$E/deep-sweep.json"
lab audit | tee "$E/audit-sweep.json"
```

Check the same event count, zero unresolved receipts, zero missing, extra or changed events and a successful deep result. Compare `inventory-after-sweep.json` totals with local post-sweep bytes. The live storage breakdown has chunks, token indexes and footers. Those bytes are already part of stored segments. Never add them a second time. In step 10 skip the reader stop commands if you stopped them here. Still remove the stopped containers.

## 9. Run the remaining faults on fresh prefixes

Follow step 10 for the previous run before changing its configuration. Repeat steps 4 through 8 for each fault. Reuse the authorized raw source on A. Skip the rsync and multiplier blocks when the same files are already present. Prepare a new oracle and fresh prefix for each trial. Change the run ID on all hosts, issue fresh credentials if needed and check clocks. Use only hosts dedicated to the current exercise. Save the start and end times from A. For a different kind of fault, replace the two `--failure` arguments with the observed windows. A run without a fault is a [control round](#run-a-control-round-without-a-fault): it passes `--control` in their place. The checker fails a run that gives neither. Require independent proof of the fault in addition to the client verdict.

| Exercise | Procedure | Required result |
|---|---|---|
| VM stops responding | While B owns work, stop B through the cloud console for 90 seconds. Keep A and C alive. Confirm files complete while B is absent, then start B once. | No manual application restart. Check missed scrapes, lost ownership, takeover after lease expiry and new start times. VM replacement itself needs cloud automation. |
| Frozen processes | On B pause this run's reader and first writer with Docker pause for 75 seconds. Unpause both even if checks fail. | Work moves elsewhere, the resumed writer cannot publish with stale ownership, no skipped or repeated input. |
| CPU saturation | Record the original limits. Temporarily reduce the targeted reader and writer CPU quotas to 0.25 cores via Docker update under concurrent traffic. Restore 4 and 2 cores after 60 seconds. | Check quota-relative CPU, throttle time, readiness, queueing and overload counters. A busy core alone must not force a restart. |
| Memory pressure | In a separate disposable run reduce one node's memory limit below its working set and restore it after 30 seconds. Keep a second shell available to restore the original limit. | Record the actual cgroup OOM counter or exit status. No OOM evidence means the exercise was inconclusive. Check bounded retries and automatic restart. |
| Disk pressure | Before starting B, add `TRAILGREP_INGEST_MIN_FREE_BYTES=1099511627776` to its private `storage.env` if the disk is below 1 TiB. Verify refusal. Remove the override before the next fresh deployment. | B defers new work before exhaustion. Others finish the job. This tests the low-space guard. For OS write errors use a disposable small volume, never fill the host root disk. |
| Connectivity loss | Temporarily deny only B's route to the test bucket or B's reader traffic through a scoped lab firewall rule. Set an automatic rollback and keep the administration route open. | Other nodes continue, timeouts and retry counters increase, ownership and readiness recover after rule removal. |
| Total storage outage | On a separate prefix interrupt all access to the test store for longer than the request deadline. Restore it once. | Bounded explicit errors are expected. Never return a successful empty or incomplete result. Require full recovery and a clean audit. Keep this separate from the zero-error availability rounds. |
| Corruption and restore | Rehearse the [offline recovery drill](../../docs/site/operations/backup-and-restore.md) with `PYTHONPATH=src python3 -m bench.harness.restore_drill`. Inject damage only into the drill's disposable copies. | Reject the damaged archive, segment and checkpoint. Recover the exact event inventory and replay zero. This is a local recovery test. |
| Resource retention | Run the [native soak](#repeat-the-native-eight-hour-soak-on-an-idle-vm) on an idle lab host with a fresh output directory. Also leave the distributed readers serving traffic for eight hours in a separate run. | Require a completed report, no violations and stable idle memory, process handles, threads and scratch storage. Record distributed metrics separately. |

If a cloud firewall is stateful, an existing connection can remain established. Confirm actual impairment through measurements. Never report a proposed fault as observed. For a lost SSH session, reconnect and re-create the shell functions and variables in step 5. Inspect the lab before resuming. Do not blindly repeat a partially completed start or crash.

### Run a control round without a fault

A control round is the same deployment and load with nothing injected. Use it as the clean side of a comparison and to tell what a fault changed. Keep steps 1–6 unchanged and skip step 7. When `check_nodes` has passed in step 6, save the restart count and the start time of the nine containers from the session on A.

```bash
states() { { lab inspect; remote b inspect; remote c inspect; } | awk '{print $1, $3, $4}'; }
states > "$E/control.before"
test "$(wc -l < "$E/control.before")" -eq 9
```

Step 8 has no `b.window` and `c.window` to read in this round. Run its block as it is up to `wait "$SCRAPER" || true`. In place of the two `read -r` lines and the loop that follow, run this. `cmp` is the proof that the round was clean, as a fault round needs proof of its fault: no container restarted, and each has the start time it began with. `--control` tells the checker that the run has no failure window.

```bash
states > "$E/control.after"
cmp "$E/control.before" "$E/control.after"
for phase in before after; do
  python3 -m bench.harness.cloud_check --oracle "$E/oracle" \
    --logs "$E/client1.jsonl" "$E/client2.jsonl" --complete "$(cat "$E/complete")" \
    --control --audit "$E/audit-$phase.json" --out "$E/verdict-$phase.json"
done
```

Require both verdicts to pass with `"control": true` and nothing under `failures`. Set `windows = 0` in the final check of step 8. Everything else is required as in the crash round: the audits, the replay, the deep checks, and from both clients the final count and the repeated ID and word pages. The checker refuses `--control` together with `--failure`, and it fails a run that names neither, so a fault round whose windows were lost cannot pass as a control round.

### Run one additional fault per fresh deployment

For the CPU and freeze rounds below, keep steps 1–6 unchanged. Use these blocks **instead of step 7**. First define `fault` and `host_ip` from step 7 without executing the two `fault` calls. Run this from A. The commands target only B's reader and first writer, check labels first, and restore the original limits on normal completion or a trapped failure. Keep a second management session open for recovery if the entire controller is lost.

```bash
mode=freeze   # use cpu for the separate CPU round
lab status > "$E/before-b.json"
python3 - "$E/before-b.json" <<'PY'
import json, sys
s = json.load(open(sys.argv[1]))
if not 0 < s["events"] < 19392070 or not s["left"]:
    raise SystemExit("Need an active ingest window")
PY
remote b inspect > "$E/b.before"
B0=$(date +%s)
ssh tg-b bash -se -- "$RUN" "$mode" <<'HOST'
set -euo pipefail
prefix="$1-b"
r="$prefix-reader"
w="$prefix-writer1"
for target in "$r" "$w"; do
  test "$(docker inspect -f '{{index .Config.Labels "trailgrep.lab"}}' "$target")" = "$prefix"
done
case "$2" in
  freeze)
    trap 'docker unpause "$r" "$w" >/dev/null || true' EXIT
    docker pause "$r" "$w"
    sleep 75
    ;;
  cpu)
    trap 'docker update --cpus 4 "$r" >/dev/null; docker update --cpus 2 "$w" >/dev/null' EXIT
    docker update --cpus 0.25 "$r" "$w"
    sleep 60
    ;;
  *) exit 2 ;;
esac
HOST
B1=$(date +%s)
printf '%s %s\n' "$B0" "$B1" > "$E/b.window"
remote b inspect > "$E/b.after"
check_nodes
lab status | tee "$E/after-b.json"
```

These rounds produce only one window. Remove the line reading `c.window` and the `--failure "$C0" "$C1"` pair in step 8. Set `windows = 1` in the final check of step 8. Confirm the observed CPU throttling or failed scrapes in the interval. If the overlay was not applied or no requests completed in the window, label the drill inconclusive and repeat it. CPU pressure does not require a restart. For an actual VM interruption, use the same B window markers with the cloud operation between them. Stop only B, leave it down for 90 seconds, start it and wait for all three roles to be ready. Ensure its original private address and disk are retained.

| Provider | Where to operate on B | What to verify |
|---|---|---|
| Azure | Virtual machines → B → Stop, then Start | Same NIC address and OS disk, VM running, Docker enabled, authenticated probes recover |
| AWS | EC2 → Instances → B → Instance state → Stop instance, then Start instance | EBS-backed instance, same private IP and role, instance status checks pass |
| GCP | Compute Engine → VM instances → B → Stop, then Start | Original boot disk, internal address, network tags and storage route |

A manually started VM demonstrates application restart after host recovery. To claim automatic host replacement, separately configure the cloud supervisor, make it restore the same identity or update the target list and certificates, and observe an unassisted replacement. Never use termination or deletion to simulate a temporary stop.

For the **distributed eight-hour run**, create another fresh run ID. In step 8 change only the post-completion `sleep 180` to `sleep 28800`. Leave clients, monitoring, readers and watch-mode writers running. Provision sufficient credential lifetime and evidence disk space. Keep the host clocks and the SSH controller session alive, for example in a protected terminal multiplexer. Check progress from a second session, then perform the same audits. This holds the completed index under search load with idle writers. The separate native soak repeatedly writes, searches and compacts fresh local indexes. Report the two scopes separately.

### Repeat the native eight-hour soak on an idle VM

Run this separately from the distributed throughput measurement. Use the same deployed image and the lab variables from A. Pick a fresh output name for each attempt. The process performs local writes and searches with no network. It uses a private temporary index and leaves its evidence in the mounted directory. Do not run this example while measuring other workloads on the same machine.

```bash
set -euo pipefail
cd /opt/tg-lab/current
IMAGE=$(python3 -c 'import json; print(json.load(open("/srv/tg-lab/lab.json"))["image"])')
test -d "$E"
SOAK="native-soak-$(date -u +%Y%m%d%H%M%S)"
docker run --rm --pull=never --network none --no-healthcheck \
  -v "$PWD/bench:/lab/bench:ro" -v "$E:/evidence" -w /lab \
  -e PYTHONPATH=/lab -e TRAILGREP_CHUNK_NATIVE=require --entrypoint python \
  "$IMAGE" -m bench.harness.soak --out "/evidence/$SOAK" \
  --duration-seconds 28800 --readers 2 --writers 2 --batch-events 128 \
  --sample-seconds 60 --idle-seconds 2 --pause-seconds 1
python3 - "$E/$SOAK/report.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
if (r["status"] != "passed" or r["elapsed_seconds"] < 28800 or r["violations"]
        or r["reader"] != "native" or r["writer"] != "native"
        or not r["totals"]["events"] or not r["totals"]["searches"]):
    raise SystemExit("Incomplete or unsuccessful native soak")
print(r["elapsed_seconds"], r["totals"], r["worst_growth"])
PY
```

From a second session inspect the report's status, last sample and totals. Each sample follows an idle period. The default rolling growth limits are 64 MiB resident memory, two threads, four file descriptors, four scratch files and 4 MiB of scratch data. Preserve both `report.json` and `samples.jsonl`. A short or interrupted new run does not satisfy this procedure.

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

### Compare the same windows on every cloud

Run this on A after both verdicts pass, before removing evidence or changing the configuration. The first window includes live writes and the requested faults. The second starts 60 seconds after the completion poll to allow convergence. Use exactly 60 seconds in that window across providers and retain the same client pacing. Queries crossing boundaries are excluded. The two verdict files separately contain failure-window latencies, coverage and convergence per client.

```bash
python3 - "$E" <<'PY' | tee "$E/search-windows.json"
import json, math, sys
from pathlib import Path
e = Path(sys.argv[1])
if not all(json.loads((e / f"verdict-{p}.json").read_text())["passed"] for p in ("before","after")):
    raise SystemExit("Missing successful client verdicts")
rows = [json.loads(s) for name in ("client1","client2")
        for s in (e / (name+".jsonl")).read_text().splitlines() if s.strip()]
complete = float((e/"complete").read_text())
def window(start, end):
    group = [r for r in rows if start <= r["at"] and r["at"]+r["seconds"] <= end]
    if len({r["client"] for r in group}) != 2 or end <= start:
        raise SystemExit("Window has insufficient coverage")
    times = sorted(1000*r["seconds"] for r in group)
    return {"requests":len(times), "qps":len(times)/(end-start),
            **{f"p{q}_ms":times[math.ceil(len(times)*q/100)-1] for q in (50,95,99)}}
print(json.dumps({"mixed":window(min(r["at"] for r in rows),complete),
                  "steady":window(complete+60,complete+120)}, indent=2))
PY
```

The query loop includes two cache-bypassing queries and a 0.7-second pause between requests. A steady window on this workload is different from a saturated warm benchmark. For a separate load test, use a fresh prefix, keep the same source and change only the pause in the **lab copy** of `bench/harness/three_vm.py` on A from `0.7` to `0` in the client command. Record that diff. For four clients, set `CLIENTS` in the lab copy to `("client1", "client2", "client3", "client4")`, pass all four log paths to both verdict commands and update the expected client count, log list and coverage check in the two summaries. Leave those values in place through cleanup so every client is removed. Check that A has capacity for the extra planners. Report their CPU as well as the readers' CPU. Do not compare different client counts or query mixes as a revision change.

Use a fresh private prefix for each repetition. Alternate the revision that goes first and label the same configuration in all results. Compare the median of the per-run p95 values, QPS, ingest events/s, batch p95 and post-sweep bytes. For any metric use `100 × (candidate / baseline − 1)`. More than 5% lower throughput or more than 5% higher latency or storage fails the performance check. A functional failure invalidates a comparison, even if that run was fast. Never mix incompatible baselines or silently skip a failed round.

### Diagnose an incomplete run

| Symptom | First check | Decision |
|---|---|---|
| Container exits immediately | Verify image ID, UID 10001 read access to the mounted certificate and key, volume permissions and host port availability. Inspect only that run's logs locally. | Fix setup and restart on a new prefix. |
| Certificate verification fails | Check that the IP matches a certificate SAN and the roots bundle contains both system roots and the lab CA. Verify host time. | Reissue the certificate or correct the trust bundle. Keep verification enabled. |
| All storage probes fail | Check bucket region or account, DNS, outbound HTTPS, role, SAS or HMAC key lifetime and endpoint rules. | Require a single winning conditional write on all hosts before ingest. |
| No client queries reach a reader | Check private IP routing, network or security groups, the signing file on all hosts and the request counters. | Local fallback can mask the problem. Invalidate the round until remote participation is demonstrated. |
| Event count stalls or drops | Capture status, active leases, stalled workers, readiness and pressure counters and any 403 or 429 outcomes. | Preserve evidence. Do not delete state or rerun with empty checkpoints. |
| Query verdict fails | Read the sanitized failure reasons. Check actual crash times, missed scrapes, client coverage, stale counts and repeated ID or word page hashes. | Mark the round failed. Correct the cause and rerun. |
| Storage grows after compaction | Compare live bytes with current object inventory, grace period, versioning, soft delete and incomplete multipart uploads. | Wait for eligible cleanup. Report retained cloud versions separately. |

### Stop the fleet and remove only lab resources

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

| Cloud | Teardown checklist after evidence export |
|---|---|
| Azure | Revoke or expire the SAS. Remove temporary role grants. Check container contents, blob versions, private DNS links and endpoints. Delete the resource group only if every resource belongs to this lab. |
| AWS | Terminate the dedicated EC2 instances after checking the recorded IDs. Remove the lab instance profile and inline policy. Empty the test bucket including versions and delete markers where permitted. Check for retained EBS volumes, snapshots, network endpoints and NAT charges. |
| GCP | Disable and then delete the HMAC key. Remove the bucket grant and dedicated service account. Check soft-deleted objects and retention policies. Remove the VMs, remaining disks, addresses, firewall rules and lab NAT resources. |

Remove the temporary controller SSH authorization, node signing and scrape secrets and private CA material from the lab. Keep the sanitized report and the independently verified source manifest in protected storage. Mark a run incomplete if any required verdict, readiness sample, restart proof or audit is missing.
