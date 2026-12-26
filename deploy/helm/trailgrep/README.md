# Helm chart: Trailgrep

Runs Trailgrep on Kubernetes as one pod with two containers: Quickwit and the Trailgrep server.
The chart's ConfigMap names the engine with `TRAILGREP_ENGINE=quickwit`. Without that
setting Trailgrep uses its built-in engine (`chunk`), which this chart does not run.

> **Status, 24 December 2026.** This chart was validated structurally and never installed
> on a cluster. `helm lint` (Helm 4.3) reports no failures, `helm template` renders valid
> YAML for two sets of values, and `tests/deploy` checks the templates against the values
> file and the specs without needing Helm. No pod was started, so the probes, the volume
> permissions and the IAM role annotation are untested.

## What it creates

| Object | Purpose |
|---|---|
| Deployment | One pod, strategy `Recreate`, containers `quickwit` and `trailgrep` |
| Service | Port 8280 (API, web app and MCP endpoint), type `ClusterIP` |
| ConfigMap | Non-secret settings for both containers, among them `TRAILGREP_ENGINE=quickwit` |
| ServiceAccount | Annotated with `eks.amazonaws.com/role-arn` when `serviceAccount.roleArn` is set |
| PersistentVolumeClaim | `/var/lib/trailgrep`, which holds `trailgrep.db` |

It does not create a Secret. You create one and pass its name, so that the secret values
never pass through Helm values or release history.

## Before you install

1. Storage and a role. `deploy/terraform/aws` with `compute = "none"` and
   `eks_oidc_provider_arn` creates the bucket, the queue and a role this chart's service
   account can assume (`examples/storage-and-role-for-eks`).
2. An image. Build `deploy/docker/Dockerfile` and push it to a registry the cluster can
   pull from.
3. The Secret:

```bash
kubectl create namespace trailgrep
kubectl --namespace trailgrep create secret generic trailgrep-secrets \
  --from-literal=TRAILGREP_SECRET_KEY="$(openssl rand -hex 32)" \
  --from-literal=TRAILGREP_ADMIN_API_KEY="tgk_$(openssl rand -hex 16)"
```

## Install

```bash
helm install trailgrep deploy/helm/trailgrep --namespace trailgrep \
  --set image.repository=111122223333.dkr.ecr.us-east-1.amazonaws.com/trailgrep \
  --set image.tag=0.1.0 \
  --set existingSecret=trailgrep-secrets \
  --set objectStoreUrl=s3://example-trailgrep-index/collect \
  --set quickwit.indexRootUri=s3://example-trailgrep-index/indexes \
  --set awsRegion=us-east-1 \
  --set serviceAccount.roleArn=arn:aws:iam::111122223333:role/trailgrep-service
```

The service account must be `trailgrep/trailgrep` (namespace and release name `trailgrep`) to
match the default `eks_service_account` of the Terraform module, or set that variable to
the name you use.

## Values

Four values have no default and the chart refuses to render without them:
`image.repository`, `existingSecret`, `objectStoreUrl` and `quickwit.indexRootUri`.

| Value | Default | Purpose |
|---|---|---|
| `image.repository`, `image.tag` | required, chart `appVersion` | Trailgrep image |
| `existingSecret` | required | Secret with `TRAILGREP_SECRET_KEY` and `TRAILGREP_ADMIN_API_KEY` |
| `objectStoreUrl` | required | `TRAILGREP_OBJSTORE_URL`, as `s3://bucket/prefix` |
| `quickwit.indexRootUri` | required | Where Quickwit keeps index splits |
| `quickwit.metastoreUri` | same as `indexRootUri` | File-backed metastore in the bucket |
| `quickwit.metastoreUriSecret.name`, `.key` | empty | Read a `postgres://` metastore URI from a Secret |
| `quickwit.image.tag` | `0.9.3` | Quickwit version |
| `quickwit.s3Endpoint` | empty | Custom endpoint for S3-compatible storage |
| `quickwit.dataSizeLimit` | `50Gi` | Scratch volume for the write-ahead log and split cache |
| `awsRegion` | empty | Region of the buckets and the queue |
| `serviceAccount.create`, `.name`, `.roleArn`, `.annotations` | `true`, release name, empty, `{}` | Identity of the pod |
| `service.type`, `.port`, `.annotations` | `ClusterIP`, `8280`, `{}` | The Service |
| `persistence.enabled`, `.size`, `.storageClass`, `.existingClaim`, `.accessMode` | `true`, `20Gi`, cluster default, empty, `ReadWriteOnce` | Volume for `trailgrep.db` |
| `resources`, `quickwit.resources` | 2 CPU and 4 Gi; 2 CPU and 8 Gi (requests) | Container resources |
| `extraEnv` | `[]` | Extra environment variables for the Trailgrep container |
| `podSecurityContext`, `securityContext`, `quickwit.securityContext` | non-root user 10001 for Trailgrep | Security contexts |
| `imagePullSecrets`, `podAnnotations`, `nodeSelector`, `tolerations`, `affinity` | empty | Scheduling and registry access |

## Production settings

The chart sets the settings of `docs/spec/api.md`. The server has more, listed in
`docs/site/operations/configuration.md`; pass them with `extraEnv`. Like the rest of the
chart, the values below were rendered and never installed on a cluster.

```yaml
extraEnv:
  - name: TRAILGREP_PUBLIC_URL
    value: https://trailgrep.example.com
  - name: TRAILGREP_TRUST_PROXY
    value: "true"
  - name: TRAILGREP_METRICS_TOKEN
    valueFrom:
      secretKeyRef:
        name: trailgrep-secrets
        key: TRAILGREP_METRICS_TOKEN
```

`TRAILGREP_ENGINE_INDEX_PREFIX` goes the same way. It is what a deployment puts before its
index names in the engine, and it matters only when several deployments use one
Quickwit node. This chart starts a Quickwit container in the pod, so a release has its
own engine and needs no prefix. Set it only for a release you point at a shared engine,
before the first event arrives, and run every `trailgrep` command for that release with the
same value. See `docs/site/operations/running-more-than-one.md`.

```yaml
extraEnv:
  - name: TRAILGREP_ENGINE_INDEX_PREFIX
    value: acme-prod-
```

- **TLS ends at the ingress or load balancer.** `TRAILGREP_PUBLIC_URL` with `https://`
  turns on the `Secure` cookie flag and `Strict-Transport-Security`. `TRAILGREP_TRUST_PROXY`
  makes the server read the caller's address from the last entry of `X-Forwarded-For`;
  set it only when every request reaches the pod through a proxy you run. The server can
  also speak TLS itself (`TRAILGREP_TLS_CERT`, `TRAILGREP_TLS_KEY`), but the chart's probes ask
  over plain HTTP, so the chart does not offer that.
- **Metrics.** `GET /metrics` on the Service port answers in the Prometheus text format
  to a bearer token equal to `TRAILGREP_METRICS_TOKEN` (at least 16 characters), or to an
  API key with the `settings:read` permission. It is never open without a credential.
- **Rate limits.** `TRAILGREP_RATE_LIMIT` changes the requests allowed each minute; the
  default is `api=1200,anonymous=120,ingest=6000`.
- **Backups.** Run `trailgrep backup` in the `trailgrep` container and copy the file out of the
  pod. It holds the SQLite databases of `/var/lib/trailgrep`, not the secret key and not the
  index in the bucket.

```bash
kubectl exec --namespace trailgrep deploy/trailgrep -c trailgrep -- mkdir -p /var/lib/trailgrep/backups
kubectl exec --namespace trailgrep deploy/trailgrep -c trailgrep -- trailgrep backup /var/lib/trailgrep/backups/trailgrep-backup.tar.gz --force
```

## Limits you should know

- **One pod.** The replica count is fixed at 1 and the strategy is `Recreate`. Trailgrep
  keeps metadata in a SQLite file and the default Quickwit metastore is a file in S3;
  neither supports two writers. An upgrade means a short outage. The server has a
  worker lease that stops a second server process on the same data directory from
  repeating the background work, but it is protection against an accident on one
  host, not a way to run two pods: a second pod would bring a second Quickwit writer,
  and SQLite's WAL mode needs every process on one host. The chart has no setting for
  the replica count for that reason.
- **Quickwit is reachable only inside the pod.** It has no authentication, so it listens
  on `127.0.0.1` and the Service does not expose it.
- **Quickwit's scratch volume is an `emptyDir`.** Events accepted but not yet committed
  to a split are lost when the pod is replaced.
- **Plain HTTP.** Put an ingress or load balancer with TLS in front of the Service
  before you expose it outside the cluster.
- **The Quickwit container runs as root**, as the upstream image does, with privilege
  escalation off and all capabilities dropped.

## Upgrade and remove

```bash
helm upgrade trailgrep deploy/helm/trailgrep --namespace trailgrep --reuse-values --set image.tag=0.1.1
helm uninstall trailgrep --namespace trailgrep
```

The chart marks its PersistentVolumeClaim with `helm.sh/resource-policy: keep`, so
`helm uninstall` leaves the claim and `trailgrep.db` in place. Delete the claim yourself
when you are sure. Back up before an upgrade
(`docs/site/getting-started/upgrade-and-backup.md`).
