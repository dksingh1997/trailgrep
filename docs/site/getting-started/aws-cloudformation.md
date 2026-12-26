---
title: AWS setup with CloudFormation
description: Create the index bucket, the service role, the notification queue and an optional Fargate service with two CloudFormation templates.
order: 31
---

# AWS setup with CloudFormation

Two CloudFormation templates create everything described in [AWS setup](aws-setup.md).
Use this page if your team manages infrastructure with CloudFormation. You run a
handful of AWS CLI commands; the same templates also work in the console.

> **Note** Status on 24 December 2026. Both templates were validated structurally and
> not applied. Automated checks parse them, check every parameter constraint, check that
> every reference points at something that exists, and check the IAM statements. No
> stack was created and `aws cloudformation validate-template` was not run. Property
> names were written from the resource reference and may contain mistakes that only
> CloudFormation finds. Always create a change set and read it first.

| Template | Deploy it in | Creates |
|---|---|---|
| `deploy/cloudformation/trailgrep-stack.yaml` | The account where Trailgrep runs | Index bucket, service role, queue, dead-letter queue, and optionally an ECS Fargate service |
| `deploy/cloudformation/trailgrep-log-access.yaml` | Each other account that holds logs | A read-only role guarded by an external id, and a queue next to the log bucket |

## Step 1: storage, role and queue

Start without compute. This creates the bucket, the role and the queue, and nothing
that costs money while idle.

```bash
aws cloudformation deploy \
  --stack-name trailgrep \
  --template-file deploy/cloudformation/trailgrep-stack.yaml \
  --capabilities CAPABILITY_NAMED_IAM \
  --no-execute-changeset \
  --parameter-overrides \
      LogBucketNames=example-cloudtrail-logs \
      Compute=none
```

`--no-execute-changeset` creates a change set and prints the command that shows it.
Read the list of resources. When it is what you expect, run the same command again
without `--no-execute-changeset`.

`CAPABILITY_NAMED_IAM` is required because the template creates IAM roles with names.

`LogBucketNames` is a comma-separated list without spaces. If a log bucket uses SSE-KMS
with your own key, add `LogBucketKmsKeyArns` with the key ARNs, also comma-separated.

## Step 2: read the outputs

```bash
aws cloudformation describe-stacks --stack-name trailgrep \
  --query 'Stacks[0].Outputs[].[OutputKey,OutputValue]' --output table
```

| Output | Meaning |
|---|---|
| `IndexBucketName` | The index bucket |
| `IndexRootUri` | Value for `QW_METASTORE_URI` and `QW_DEFAULT_INDEX_ROOT_URI` |
| `ObjectStoreUrl` | Value for `TRAILGREP_OBJSTORE_URL` |
| `ServiceRoleArn` | The service role |
| `QueueUrl`, `QueueArn` | The notification queue |
| `DeadLetterQueueUrl` | The dead-letter queue |
| `InstanceProfileName` | With `Compute=none`: an instance profile for the service role, for an EC2 instance you launch yourself |
| `ClusterName`, `ServiceName`, `LogGroupName`, `SecurityGroupId` | With `Compute=ecs` |

## Step 3: send bucket notifications to the queue

CloudFormation cannot change the notification settings of a bucket that the stack did
not create, so the template never touches your log buckets. Add the notification with
two commands per bucket. First look at what the bucket already has:

```bash
aws s3api get-bucket-notification-configuration --bucket example-cloudtrail-logs
```

If that prints nothing, the bucket has no notifications and you can add one:

```bash
QUEUE_ARN="$(aws cloudformation describe-stacks --stack-name trailgrep \
  --query "Stacks[0].Outputs[?OutputKey=='QueueArn'].OutputValue" --output text)"

cat > notification.json <<EOF
{
  "QueueConfigurations": [
    {
      "Id": "trailgrep-object-created",
      "QueueArn": "${QUEUE_ARN}",
      "Events": ["s3:ObjectCreated:*"]
    }
  ]
}
EOF

aws s3api put-bucket-notification-configuration \
  --bucket example-cloudtrail-logs \
  --notification-configuration file://notification.json
```

> **Warning** `put-bucket-notification-configuration` replaces the whole configuration
> of the bucket. If the first command printed existing entries, merge them into
> `notification.json` before you run the second, or you will switch them off.
> [AWS setup with the AWS CLI](aws-manual-cli.md) shows the merge, and
> [AWS troubleshooting](aws-troubleshooting.md) covers the errors this step can raise.

## Step 4: add compute (optional)

To let the stack run Trailgrep on ECS Fargate, create the two secrets first. Their values
never appear in the template or in the stack's parameters; the stack receives only
their ARNs.

```bash
aws secretsmanager create-secret --name trailgrep/secret-key \
  --secret-string "$(openssl rand -hex 32)" --query ARN --output text
aws secretsmanager create-secret --name trailgrep/admin-api-key \
  --secret-string "tgk_$(openssl rand -hex 16)" --query ARN --output text
```

Each command prints an ARN. Then update the stack. Parameters you set earlier keep
their values.

```bash
aws cloudformation deploy \
  --stack-name trailgrep \
  --template-file deploy/cloudformation/trailgrep-stack.yaml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
      Compute=ecs \
      VpcId=vpc-0123456789abcdef0 \
      SubnetId=subnet-0123456789abcdef0 \
      AllowedCidr=10.0.0.0/16 \
      TrailgrepImage=111122223333.dkr.ecr.us-east-1.amazonaws.com/trailgrep:0.1.0 \
      EcrRepositoryArns=arn:aws:ecr:us-east-1:111122223333:repository/trailgrep \
      SecretKeySecretArn=arn:aws:secretsmanager:us-east-1:111122223333:secret:trailgrep/secret-key-AbCdEf \
      AdminApiKeySecretArn=arn:aws:secretsmanager:us-east-1:111122223333:secret:trailgrep/admin-api-key-AbCdEf
```

Replace every value with your own. The stack refuses `Compute=ecs` when the network,
image or secret parameters are missing, before it creates anything.

What this adds:

- An ECS cluster and a service with one Fargate task. The task has two containers,
  `quickwit` and `trailgrep`. Quickwit listens on the loopback address of the task only.
- An EFS file system for `trailgrep.db`, so that metadata survives task replacement.
- A security group that accepts port 8280 from `AllowedCidr` and nothing else.
  `0.0.0.0/0` is rejected.
- A task execution role that can read the two secrets, write logs and pull the image.
  The containers themselves cannot use it.

Read the admin API key back when you need it. The setup page asks for it on the first
visit, when you create the first administrator, and the command line and scripts send
it with every request. You sign in to the web app with the user name and password you
choose on that page, not with the key:

```bash
aws secretsmanager get-secret-value --secret-id trailgrep/admin-api-key \
  --query SecretString --output text
```

The task has a private address. Reach it from inside the VPC, through a VPN, or through
a load balancer that you add.

### Compute parameters

| Parameter | Default | Meaning |
|---|---|---|
| `Compute` | `none` | `none` or `ecs` |
| `VpcId`, `SubnetId` | empty | Network for the task. One subnet |
| `AllowedCidr` | empty | The one range that may reach port 8280 |
| `AssignPublicIp` | `DISABLED` | Give the task a public address. Needed only in a public subnet without NAT |
| `TrailgrepImage` | empty | Image with tag or digest |
| `QuickwitImage` | `quickwit/quickwit:0.9.3` | Quickwit image |
| `EcrRepositoryArns` | empty | Private ECR repositories the task may pull from |
| `SecretKeySecretArn`, `AdminApiKeySecretArn` | empty | The two secrets |
| `MetastoreUriSecretArn` | empty | A secret holding a `postgres://` metastore URI, if you bring your own database |
| `TaskCpu`, `TaskMemory` | `4096`, `16384` | Task size in CPU units and MiB. See [Sizing](sizing.md) |
| `CpuArchitecture` | `ARM64` | `ARM64` or `X86_64`. Build the image for the same architecture |
| `EphemeralStorageGiB` | `100` | Scratch disk for Quickwit |
| `LogRetentionDays` | `30` | Retention of the container logs |

## Log buckets in other accounts

In the log account, deploy the second template. Choose an external id and keep it:
CloudFormation does not show it again.

```bash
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

`TrailgrepRoleArn` is the `ServiceRoleArn` output of the main stack. Optional parameters:
`LogBucketPrefix` limits the role to one key prefix, `KmsKeyArns` lists the keys of an
encrypted bucket, and `CreateQueue=false` leaves out the queue.

The stack outputs `RoleArn`, `QueueUrl`, `QueueArn` and `DeadLetterQueueUrl`. Then, back
in the Trailgrep account, allow the service role to assume the new role:

```bash
aws cloudformation deploy \
  --stack-name trailgrep \
  --template-file deploy/cloudformation/trailgrep-stack.yaml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
      LogSourceRoleArns=arn:aws:iam::444455556666:role/trailgrep-log-access
```

Add the bucket notification in the log account as in step 3, with the `QueueArn` of the
log-access stack. To cover many accounts, deploy `trailgrep-log-access.yaml` as a StackSet
with the same parameters.

## Update and delete

To change a parameter, run `aws cloudformation deploy` again with the new value. To
remove everything:

```bash
aws cloudformation delete-stack --stack-name trailgrep
```

The index bucket has `DeletionPolicy: Retain`, so deleting the stack keeps the bucket
and your index. Empty and delete the bucket yourself when you are sure. Remove the
notification from each log bucket too; it points at a queue that no longer exists.

## Limits of these templates

- Compute is `ecs` or `none`. A single EC2 instance and a role for an EKS service
  account exist only in the [Terraform module](aws-terraform.md).
- One subnet and one allowed range.
- The ARNs built from `LogBucketNames` use the `aws` partition. The main template does
  not work unchanged in GovCloud or China regions.
- The dead-letter queue has no redrive allow policy, so any queue in the account could
  name it as its dead-letter queue.

## Next

- [Connect your first source](first-source.md)
- [AWS troubleshooting](aws-troubleshooting.md)
