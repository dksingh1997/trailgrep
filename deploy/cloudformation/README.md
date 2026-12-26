# CloudFormation templates

Two templates for teams that use CloudFormation instead of Terraform.

> **Status, 24 December 2026.** These templates were validated structurally and never
> deployed. `tests/deploy` parses them, checks the top-level sections, the parameter
> constraints, that every `!Ref`, `!GetAtt`, `!Sub` variable and condition points at
> something that exists, and that the IAM statements are least privilege. No stack was
> created and `aws cloudformation validate-template` was not run, because both need an
> AWS account. Property names were written from the resource reference and may contain
> mistakes that only CloudFormation finds. Create a change set and read it first.

| Template | Deploy it in | Creates |
|---|---|---|
| `trailgrep-stack.yaml` | The account where Trailgrep runs | Index bucket, service role, queue and dead-letter queue, and optionally an ECS Fargate service |
| `trailgrep-log-access.yaml` | Each other account that holds logs | A read-only role for the Trailgrep service role, guarded by an external id, and a queue next to the log bucket |

## trailgrep-stack.yaml

```bash
aws cloudformation deploy \
  --stack-name trailgrep \
  --template-file deploy/cloudformation/trailgrep-stack.yaml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
      LogBucketNames=example-cloudtrail-logs \
      Compute=none
```

`CAPABILITY_NAMED_IAM` is required because the template creates IAM roles with names.
Add `--no-execute-changeset` to get a change set to review instead of a deployment.

### Parameters

| Parameter | Default | Purpose |
|---|---|---|
| `Name` | `trailgrep` | Prefix for resource names |
| `LogBucketNames` | empty | Comma-separated log buckets in this account, read-only |
| `LogBucketKmsKeyArns` | empty | Comma-separated KMS keys of encrypted log buckets |
| `LogSourceRoleArns` | empty | Comma-separated roles in other accounts the service may assume |
| `IndexBucketName` | generated | Name of the index bucket |
| `IndexBucketKmsKeyArn` | empty | Customer managed key for the index bucket; empty means SSE-S3 |
| `IncompleteUploadDays` | `7` | Days before an unfinished multipart upload is aborted |
| `QueueVisibilityTimeoutSeconds` | `300` | Must exceed the time to ingest one file |
| `DlqMaxReceiveCount` | `5` | Attempts before a message goes to the dead-letter queue |
| `Compute` | `none` | `none` or `ecs` |
| `VpcId`, `SubnetId` | empty | Network for the task, required with `ecs` |
| `AllowedCidr` | empty | One range that may reach port 8280; `0.0.0.0/0` is rejected |
| `AssignPublicIp` | `DISABLED` | Public IP for the task |
| `TrailgrepImage` | empty | Trailgrep image with tag or digest, required with `ecs` |
| `QuickwitImage` | `quickwit/quickwit:0.9.3` | Quickwit image |
| `EcrRepositoryArns` | empty | Private ECR repositories to pull from |
| `SecretKeySecretArn` | empty | Secret for `TRAILGREP_SECRET_KEY`, required with `ecs` |
| `AdminApiKeySecretArn` | empty | Secret for `TRAILGREP_ADMIN_API_KEY`, required with `ecs` |
| `MetastoreUriSecretArn` | empty | Secret with a `postgres://` metastore URI |
| `TaskCpu`, `TaskMemory` | `4096`, `16384` | Fargate task size |
| `CpuArchitecture` | `ARM64` | `ARM64` or `X86_64` |
| `EphemeralStorageGiB` | `100` | Task scratch disk for Quickwit |
| `LogRetentionDays` | `30` | CloudWatch Logs retention |

A `Rules` section refuses `Compute=ecs` without the network, image and secret parameters,
so a mistake fails before any resource is created.

### Outputs

`IndexBucketName`, `IndexRootUri` (for `QW_METASTORE_URI` and
`QW_DEFAULT_INDEX_ROOT_URI`), `ObjectStoreUrl` (for `TRAILGREP_OBJSTORE_URL`),
`ServiceRoleArn`, `QueueUrl`, `QueueArn`, `DeadLetterQueueUrl`, and depending on
`Compute`: `InstanceProfileName` (`none`), or `ClusterName`, `ServiceName`,
`LogGroupName` and `SecurityGroupId` (`ecs`).

### Differences from the Terraform module

- Compute is `ecs` or `none`. A single EC2 instance and the EKS service-account trust
  exist only in `deploy/terraform/aws`. With `Compute=none` the stack creates an instance
  profile, so that you can launch an instance with the service role yourself.
- One subnet and one allowed range, where the Terraform module takes lists.
- The ARNs built from `LogBucketNames` use the `aws` partition. The template does not
  work unchanged in GovCloud or China regions.
- **It never changes a log bucket.** CloudFormation cannot add a notification to a
  bucket that the stack did not create. After the stack exists, add the notification
  yourself with the queue ARN from the outputs;
  `docs/site/getting-started/aws-manual-cli.md` has the commands.
- The dead-letter queue has no redrive allow policy (it would be a circular reference
  inside one template). Any queue in the account could name it as a dead-letter queue.
- The index bucket has `DeletionPolicy: Retain`. Deleting the stack keeps your data;
  empty and delete the bucket yourself when you are sure.

## trailgrep-log-access.yaml

```bash
# The external id is not echoed by CloudFormation later, so keep the value: you enter
# the same one in Trailgrep.
EXTERNAL_ID="$(openssl rand -hex 16)"
echo "$EXTERNAL_ID"

aws cloudformation deploy \
  --stack-name trailgrep-log-access \
  --template-file deploy/cloudformation/trailgrep-log-access.yaml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
      TrailgrepRoleArn=arn:aws:iam::111122223333:role/trailgrep-service \
      ExternalId="$EXTERNAL_ID" \
      LogBucketName=example-org-cloudtrail
```

| Parameter | Default | Purpose |
|---|---|---|
| `TrailgrepRoleArn` | required | The Trailgrep service role (output `ServiceRoleArn` of the main stack) |
| `ExternalId` | required | 16 to 128 characters; the same value is entered in Trailgrep. Not echoed |
| `LogBucketName` | required | The log bucket in this account |
| `LogBucketPrefix` | empty | Limit access to keys with this prefix |
| `KmsKeyArns` | empty | Comma-separated KMS keys that encrypt the log objects |
| `CreateQueue` | `true` | Create the queue and dead-letter queue |
| `RoleName` | `trailgrep-log-access` | Name of the role |

Outputs: `RoleArn`, `LogBucketName`, `QueueUrl`, `QueueArn`, `DeadLetterQueueUrl`.

Put `RoleArn` into `LogSourceRoleArns` of the main stack and update it. Both sides are
needed: this stack lets the role be assumed, the main stack lets the service assume it.

To deploy to many accounts at once, use the template in a StackSet with the same
parameters.

## Secrets

Create the two secrets before you deploy with `Compute=ecs`:

```bash
aws secretsmanager create-secret --name trailgrep/secret-key \
  --secret-string "$(openssl rand -hex 32)"
aws secretsmanager create-secret --name trailgrep/admin-api-key \
  --secret-string "tgk_$(openssl rand -hex 16)"
```

Each command prints the secret's ARN for `SecretKeySecretArn` and `AdminApiKeySecretArn`.
