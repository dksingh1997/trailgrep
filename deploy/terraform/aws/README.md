# Terraform module: Trailgrep on AWS

Creates what a production install of Trailgrep needs in your own AWS account.

> **Status, 24 December 2026.** This module was validated structurally and never applied.
> What was checked: `terraform fmt -check` (Terraform 1.17) accepts every file, and
> `tests/deploy` checks brackets, variables, references, the IAM statements and the
> rendered user-data script. What was not done: `terraform init`, `validate`, `plan` and
> `apply` were not run, because they need the AWS provider and an AWS account. Argument
> names were written from the provider documentation and may contain mistakes that only
> `terraform validate` finds. Run `terraform plan` and read it before you apply.

## What it creates

| Resource | Purpose |
|---|---|
| S3 bucket (index) | Quickwit metastore and index splits under `indexes/`, Trailgrep collect buffers under `collect/`. Encrypted, public access blocked, ACLs off, versioning off, incomplete multipart uploads aborted after 7 days, TLS required |
| SQS queue and dead-letter queue | The log buckets announce each new object to the queue. After 5 failed attempts a message moves to the dead-letter queue |
| Queue policy | Lets S3 send to the queue, only for the named log buckets in this account |
| IAM service role | The identity the service runs as. See "Permissions" |
| Optional bucket notifications | `manage_bucket_notifications = true` wires each log bucket to the queue |
| Optional compute | `compute = "ecs"`: one Fargate task with two containers. `compute = "ec2"`: one instance set up by a user-data script. `compute = "none"`: no compute; the role trusts EC2 and gets an instance profile for an instance you launch yourself, or trusts a Kubernetes service account when `eks_oidc_provider_arn` is set |

Not created: a VPC, a load balancer, TLS certificates, the secrets, an image registry and
a PostgreSQL database. `docs/spec/api.md` names PostgreSQL as the Quickwit metastore on
AWS; this module defaults to a file-backed metastore in the index bucket, which is correct
for one Quickwit node, and accepts a PostgreSQL URI through `metastore_uri_secret_arn`.

## Permissions

The service role may do exactly this:

| On | Actions |
|---|---|
| Log buckets (`log_bucket_names`) | `s3:ListBucket`, `s3:GetObject` |
| Log bucket KMS keys (`log_bucket_kms_key_arns`) | `kms:Decrypt`, through S3 only |
| Index bucket | `s3:ListBucket`; on objects `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject`, `s3:AbortMultipartUpload`, `s3:ListMultipartUploadParts` |
| Index bucket KMS key (`index_bucket_kms_key_arn`) | `kms:Decrypt`, `kms:GenerateDataKey`, through S3 only |
| Its queue | `sqs:ReceiveMessage`, `sqs:DeleteMessage`, `sqs:ChangeMessageVisibility`, `sqs:GetQueueAttributes` |
| Roles in other accounts (`log_source_role_arns`) | `sts:AssumeRole` |

Starting the containers needs more: reading the start-up secrets, writing container logs
and pulling images from ECR. On ECS those belong to a separate task execution role that
the containers cannot use. On EC2 there is one role, so they are attached to the service
role. `ecr:GetAuthorizationToken` is the only statement with `Resource: "*"`; AWS does not
accept anything narrower for it.

There are no wildcard actions in any Allow statement. The only `s3:*` and `sqs:*` are in
Deny statements that refuse requests without TLS. `tests/deploy/test_deploy_iam.py`
enforces all of this.

## Use

```hcl
module "trailgrep" {
  source = "./deploy/terraform/aws"

  log_bucket_names = ["example-cloudtrail-logs"]

  compute             = "ecs"
  vpc_id              = "vpc-0123456789abcdef0"
  subnet_ids          = ["subnet-0123456789abcdef0", "subnet-0fedcba9876543210"]
  allowed_cidr_blocks = ["10.0.0.0/16"]

  trailgrep_image             = "111122223333.dkr.ecr.us-east-1.amazonaws.com/trailgrep:0.1.0"
  ecr_repository_arns      = ["arn:aws:ecr:us-east-1:111122223333:repository/trailgrep"]
  secret_key_secret_arn    = "arn:aws:secretsmanager:us-east-1:111122223333:secret:trailgrep/secret-key-AbCdEf"
  admin_api_key_secret_arn = "arn:aws:secretsmanager:us-east-1:111122223333:secret:trailgrep/admin-api-key-AbCdEf"
}
```

Complete configurations are in `examples/`:

| Example | Shows |
|---|---|
| `examples/ecs-fargate` | Fargate, one log bucket, notifications managed by Terraform |
| `examples/ec2-single-node` | One EC2 instance, two log buckets, a KMS-encrypted bucket |
| `examples/storage-and-role-for-eks` | `compute = "none"` with an EKS service account, for the Helm chart |
| `examples/cross-account-logs` | A log bucket in another account, with the `aws-log-source` module |

### Secrets

Create the two secrets before you apply, so their values never enter Terraform state:

```bash
aws secretsmanager create-secret --name trailgrep/secret-key \
  --secret-string "$(openssl rand -hex 32)"
aws secretsmanager create-secret --name trailgrep/admin-api-key \
  --secret-string "tgk_$(openssl rand -hex 16)"
```

Each command prints the secret's ARN. Pass the ARNs as `secret_key_secret_arn` and
`admin_api_key_secret_arn`.

### Image

There is no public Trailgrep image yet. Build one from `deploy/docker/Dockerfile` and push it
to a registry the task or instance can pull from. The default architecture is ARM64
(Graviton); build for the architecture you deploy.

### Bucket notifications

The queue is useful once each log bucket sends its `s3:ObjectCreated:*` events to it.
There are two ways:

- `manage_bucket_notifications = true`. Terraform creates the notification. An
  `aws_s3_bucket_notification` resource owns the bucket's whole notification
  configuration and removes entries it does not know about, so use this only on buckets
  with no other notifications.
- Leave it `false` and add the notification yourself, merging it with what the bucket
  already has. `docs/site/getting-started/aws-manual-cli.md` shows the commands.

S3 can only notify a queue in the bucket's own region. Deploy this module in the region
of your log buckets, or use `aws-log-source` for buckets elsewhere.

## Variables

| Name | Default | Purpose |
|---|---|---|
| `name` | `"trailgrep"` | Prefix for resource names |
| `tags` | `{}` | Tags for every resource |
| `index_bucket_name` | generated | Name of the index bucket |
| `index_bucket_kms_key_arn` | `null` | Customer managed key for the index bucket; `null` means SSE-S3 |
| `index_bucket_force_destroy` | `false` | Allow `terraform destroy` to delete a non-empty index bucket |
| `incomplete_upload_days` | `7` | Days before an unfinished multipart upload is aborted |
| `log_bucket_names` | `[]` | Log buckets in this account, read-only |
| `log_bucket_kms_key_arns` | `[]` | KMS keys of encrypted log buckets |
| `log_source_role_arns` | `[]` | Roles in other accounts the service may assume |
| `manage_bucket_notifications` | `false` | Create the notification on each log bucket |
| `notification_filter_prefix` | `""` | Announce only keys with this prefix |
| `queue_visibility_timeout_seconds` | `300` | Must exceed the time to ingest one file |
| `queue_message_retention_seconds` | `345600` | How long the service may be down without missing objects |
| `dlq_max_receive_count` | `5` | Attempts before a message goes to the dead-letter queue |
| `compute` | `"none"` | `ecs`, `ec2` or `none` |
| `vpc_id` | `null` | VPC, required with compute |
| `subnet_ids` | `[]` | Subnets, required with compute; `ec2` uses the first |
| `allowed_cidr_blocks` | `[]` | Ranges that may reach port 8280; never `0.0.0.0/0` |
| `assign_public_ip` | `false` | Public IP for the task or instance |
| `trailgrep_image` | `null` | Trailgrep image with tag or digest, required with compute |
| `quickwit_image` | `"quickwit/quickwit:0.9.3"` | Quickwit image |
| `ecr_repository_arns` | `[]` | Private ECR repositories to pull from |
| `secret_key_secret_arn` | `null` | Secret for `TRAILGREP_SECRET_KEY`, required with compute |
| `admin_api_key_secret_arn` | `null` | Secret for `TRAILGREP_ADMIN_API_KEY`, required with compute |
| `metastore_uri_secret_arn` | `null` | Secret with a `postgres://` metastore URI |
| `log_retention_days` | `30` | CloudWatch Logs retention (`ecs`) |
| `ecs_cpu` | `4096` | Fargate CPU units |
| `ecs_memory` | `16384` | Fargate memory in MiB |
| `ecs_cpu_architecture` | `"ARM64"` | `ARM64` or `X86_64` |
| `ecs_ephemeral_storage_gb` | `100` | Task scratch disk for Quickwit |
| `load_balancer_target_group_arn` | `null` | Register the task with your load balancer |
| `ec2_instance_type` | `"m7g.xlarge"` | Instance type |
| `ec2_ami_ssm_parameter` | AL2023 arm64 | SSM parameter that resolves to the AMI |
| `ec2_data_volume_gb` | `200` | EBS volume at `/var/lib/trailgrep` |
| `eks_oidc_provider_arn` | `null` | Let an EKS service account assume the role |
| `eks_service_account` | `"trailgrep/trailgrep"` | That service account, as `namespace/name` |

Every variable except the booleans and `tags` has a validation rule.

## Outputs

| Name | Purpose |
|---|---|
| `index_bucket_name`, `index_bucket_arn` | The index bucket |
| `index_root_uri` | Value for `QW_METASTORE_URI` and `QW_DEFAULT_INDEX_ROOT_URI` |
| `objstore_url` | Value for `TRAILGREP_OBJSTORE_URL` |
| `environment` | The four settings above as a map, for Helm or systemd |
| `service_role_arn`, `service_role_name` | The service role |
| `queue_url`, `queue_arn` | The queue for object-created notifications |
| `dead_letter_queue_url`, `dead_letter_queue_arn` | The dead-letter queue |
| `security_group_id` | Security group of the service |
| `ecs_cluster_name`, `ecs_service_name`, `log_group_name` | `ecs` only |
| `instance_profile_name` | Instance profile of the service role; `null` with `ecs` or an EKS service account |
| `ec2_instance_id`, `ec2_private_ip`, `ec2_data_volume_id` | `ec2` only |

## Limits you should know

- **One task or instance.** Trailgrep keeps its metadata in a SQLite file and the default
  Quickwit metastore is a file in S3. Neither supports two writers. The ECS service is
  fixed at one task and stops the old task before starting a new one, so a deployment
  means a short outage.
- **Fargate durability.** `trailgrep.db` is on EFS and survives task replacement. Quickwit's
  write-ahead log is on the task's scratch disk and does not: events accepted but not yet
  committed to a split (up to the commit timeout) are lost if the task dies.
- **Plain HTTP.** Port 8280 has no TLS. Put a load balancer with a certificate in front
  (`load_balancer_target_group_arn`) or keep access inside a private network.
- **Queue consumer.** The specs do not yet define the setting that tells the server
  which queue to read. Until they do, the queue and its permissions are in place but
  unused; see `docs/site/getting-started/aws-setup.md`.
- **Partitions.** ARNs use the partition of the provider, so GovCloud and China regions
  should work, but nothing was tested there. The ECR registry host built for the EC2
  option assumes the `amazonaws.com` suffix.
- **EC2 access.** The instance has no SSH key and no Session Manager policy. Add what
  your organization uses.
