---
title: AWS setup
description: Understand what Trailgrep needs in your AWS account, which permissions it gets, and choose between CloudFormation, Terraform and the AWS CLI to create it.
order: 30
---

# AWS setup

To search logs that sit in S3, Trailgrep needs four things in your AWS account: a bucket
for its index, a role that can read your log buckets, a queue that hears about new log
files, and somewhere to run. This page explains each one and the permissions involved.
Then you choose one of three ways to create them.

> **Note** Status on 24 December 2026. The templates behind these pages were validated
> structurally and not applied. No stack was created, `terraform plan` was not run and
> no AWS CLI command on these pages was executed, because none of that is possible
> without an AWS account. Automated checks cover syntax, references between resources
> and the IAM statements. Review a change set or a plan before you create anything.

## What is created

| Resource | Purpose |
|---|---|
| S3 bucket for the index | Holds the search index under `indexes/` and the objects Trailgrep writes itself under `collect/`. Encrypted, public access blocked, versioning off, unfinished multipart uploads removed after 7 days, TLS required |
| IAM service role | The identity Trailgrep runs as. Read-only on your log buckets, read and write on the index bucket only |
| SQS queue | Your log buckets send a message here for each new object, so that new logs are indexed without listing the bucket |
| SQS dead-letter queue | Receives a message after 5 failed attempts, so that one bad file does not block the rest |
| Queue policy | Lets S3 send to the queue, and only for the buckets you named |
| Compute, optional | One ECS Fargate task with two containers, or one EC2 instance, or nothing if you run Trailgrep elsewhere |

Nothing in this list gives anyone outside your account access. Logs, index and metadata
stay in your account. See [Deployment models](../overview/deployment-models.md).

## How the pieces work together

The templates run Quickwit as the search engine and name it with
`TRAILGREP_ENGINE=quickwit`. They do not run Trailgrep's built-in engine (`chunk`), which
is the default when no engine is named.

1. A service such as CloudTrail writes a log file to one of your log buckets.
2. The bucket sends an object-created notification to the queue.
3. Trailgrep receives the message, reads the object with the service role, parses the
   events and sends them to Quickwit.
4. Quickwit writes index files, called splits, to the index bucket.
5. When you search, Quickwit reads only the parts of the splits that the query needs.

Trailgrep deletes a queue message only after every object named in it was ingested. If the
process stops halfway, the message becomes visible again and the object is read again;
ingest is idempotent per object.

> **Note** The queue and its permissions are created by all three methods, and each
> one outputs the queue URL. Give that URL as `queue_url` of the storage account when
> you connect the bucket; see [Connections](../ingestion/connections.md). With it,
> Trailgrep reads a new file when its notification arrives. Without it, Trailgrep lists the
> prefix once a minute. Reading a real queue was never tried: the code has unit tests
> with a fake transport only.

## Permissions the service role gets

| On | Actions | Why |
|---|---|---|
| Each log bucket you name | `s3:ListBucket`, `s3:GetObject` | Find and read log files. Nothing else: no write, no delete |
| KMS keys of encrypted log buckets | `kms:Decrypt`, through S3 only | Read objects encrypted with your own keys |
| The index bucket | `s3:ListBucket`; on objects `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject`, `s3:AbortMultipartUpload`, `s3:ListMultipartUploadParts` | Write, merge and expire index splits |
| The queue | `sqs:ReceiveMessage`, `sqs:DeleteMessage`, `sqs:ChangeMessageVisibility`, `sqs:GetQueueAttributes` | Consume notifications |
| Roles in other accounts that you list | `sts:AssumeRole` | Read log buckets in other accounts |

No statement that allows something uses a wildcard action. The only wildcard resource is
`ecr:GetAuthorizationToken`, which AWS does not accept in a narrower form; it is needed
to pull an image from a private registry and is part of the start-up permissions, not of
the data permissions. An automated test in the repository fails if a template gains
`s3:*`, `Action: "*"`, a wildcard resource on a data action, or a write action on a log
bucket.

## Before you start

You need:

- **An AWS account and permission** to create S3 buckets, SQS queues and IAM roles. For
  the compute options you also need ECS, EFS or EC2, security groups, CloudWatch Logs
  and Secrets Manager.
- **The region of your log buckets.** S3 can only notify a queue in the bucket's own
  region. Create everything in that region.
- **The names of your log buckets**, and the ARNs of their KMS keys if they use SSE-KMS.
- For compute: **a VPC and a subnet** with a route to S3, SQS, Secrets Manager,
  CloudWatch Logs and your image registry, through a NAT gateway or VPC endpoints.
- For compute: **a Trailgrep image** in a registry the task or instance can pull from.
  There is no public image yet. Build `deploy/docker/Dockerfile` and push it.
- For compute: **two secrets** in Secrets Manager. Each method shows the commands.

## Choose a method

| | CloudFormation | Terraform | AWS CLI |
|---|---|---|---|
| Page | [AWS setup with CloudFormation](aws-cloudformation.md) | [AWS setup with Terraform](aws-terraform.md) | [AWS setup with the AWS CLI](aws-manual-cli.md) |
| Files | `deploy/cloudformation/` | `deploy/terraform/aws/` and `deploy/terraform/aws-log-source/` | Commands on the page |
| Bucket, role, queue | Yes | Yes | Yes |
| ECS Fargate | Yes | Yes | No |
| Single EC2 instance | No, but it creates an instance profile | Yes | Instance profile only |
| Role for a Kubernetes service account on EKS | No | Yes | No |
| Adds the notification to your log buckets | No, you run one command | Optional | Yes |
| Cross-account log buckets | Second template | Second module | Yes |

Pick the tool your team already uses for infrastructure. If you only want to see what
is created, read the CLI page: it shows every resource as a separate command.

## Choose where Trailgrep runs

| Option | What it is | Notes |
|---|---|---|
| ECS Fargate | One task, two containers: Quickwit and the Trailgrep server | No servers to patch. `trailgrep.db` is on EFS and survives task replacement. Quickwit's write-ahead log is on the task's scratch disk and does not |
| Single EC2 instance | One instance set up by a user-data script, with a separate EBS data volume | Everything on one durable disk. You patch the instance |
| EKS | The Helm chart in `deploy/helm/trailgrep`, with the service role assumed by a Kubernetes service account | For teams that already run EKS |
| None | Only the bucket, role and queue | Run Trailgrep with [Docker](docker.md) or systemd (`deploy/systemd`) on a machine that has the role |

Every option runs exactly one Trailgrep process and one Quickwit node. Trailgrep keeps its
metadata in a SQLite file, and the default Quickwit metastore is a file in the index
bucket; each allows a single writer. A deployment therefore stops the old task before
it starts the new one, which means a short outage. [Sizing](sizing.md) says how far one
node goes.

## Log buckets in other accounts

When the logs are in a different account from the one Trailgrep runs in, create a small
role in the log account. Its trust policy has three conditions:

- the caller is in the Trailgrep account;
- the caller is exactly the Trailgrep service role;
- the call carries an **external id** that you chose.

The external id stops a third party who learns the role's ARN from getting Trailgrep to
read your logs on their behalf. It is a shared setting, not a password. The queue for
that bucket is created in the log account too, next to the bucket, and the role may
read it.

Both sides are needed. The role in the log account allows itself to be assumed, and the
service role in the Trailgrep account is allowed to assume it. Each method page has a
"cross-account" section with both steps.

## What you get at the end

Carry these four values to the next step. Every method outputs them.

| Value | Example | Used as |
|---|---|---|
| Index root URI | `s3://example-trailgrep-index/indexes` | `QW_METASTORE_URI` and `QW_DEFAULT_INDEX_ROOT_URI` of Quickwit |
| Object store URL | `s3://example-trailgrep-index/collect` | `TRAILGREP_OBJSTORE_URL` |
| Service role ARN | `arn:aws:iam::111122223333:role/trailgrep-service` | The role of the task, instance or service account |
| Queue URL | `https://sqs.us-east-1.amazonaws.com/111122223333/trailgrep-log-events` | The notification queue |

## What is not created

- A VPC, subnets or a NAT gateway.
- A load balancer or a TLS certificate. Without a certificate the server speaks plain
  HTTP on port 8280. Keep it inside a private network, put a load balancer with a
  certificate in front, or give the server a certificate of your own; see
  [TLS](../operations/tls.md).
- The two secrets and the image registry.
- A PostgreSQL database. Quickwit can keep its metastore in PostgreSQL, which is what
  you need for more than one Quickwit node. These templates default to a file-backed
  metastore in the index bucket, which is correct for one node, and accept a secret with
  a `postgres://` URI if you bring your own database.

## What it costs to run

There are no measured cost figures yet. The parts of the bill are: S3 storage and
requests for the index bucket, the Fargate task or EC2 instance, the EFS or EBS volume,
SQS requests, CloudWatch Logs, and data through a NAT gateway if you use one. Index
storage grows with volume and retention; [Sizing](sizing.md) shows how to estimate it.

## Next

1. Create the resources: [CloudFormation](aws-cloudformation.md),
   [Terraform](aws-terraform.md) or the [AWS CLI](aws-manual-cli.md).
2. If a step is refused, see [AWS troubleshooting](aws-troubleshooting.md).
3. [Connect your first source](first-source.md).
