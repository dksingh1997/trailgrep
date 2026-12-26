---
title: AWS setup with Terraform
description: Create the index bucket, the service role, the notification queue and optional compute with the Terraform modules in the repository.
order: 32
---

# AWS setup with Terraform

Two Terraform modules create everything described in [AWS setup](aws-setup.md). Use
this page if your team manages infrastructure with Terraform. The main module also
offers the two compute options that CloudFormation does not: a single EC2 instance, and
a role for a Kubernetes service account on EKS.

> **Note** Status on 24 December 2026. Both modules were validated structurally and not
> applied. `terraform fmt -check` accepts every file, and automated checks cover
> brackets, variables, references between resources, the IAM statements and the
> rendered user-data script. `terraform init`, `validate`, `plan` and `apply` were not
> run, because they need the AWS provider and an AWS account. Argument names were
> written from the provider documentation and may contain mistakes that only
> `terraform validate` finds. Read the plan before you apply.

| Module | Apply it in | Creates |
|---|---|---|
| `deploy/terraform/aws` | The account where Trailgrep runs | Index bucket, service role, queue, dead-letter queue, optional bucket notifications, optional compute |
| `deploy/terraform/aws-log-source` | Each other account that holds logs | A read-only role guarded by an external id, and a queue next to the log bucket |

The modules need Terraform 1.5 or later and the AWS provider 5.40 or later.

## Step 1: storage, role and queue

Create a folder with one file, `main.tf`. Adjust `source` to where your checkout is.

```text
terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.40, < 7.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

module "trailgrep" {
  source = "../trailgrep/deploy/terraform/aws"

  log_bucket_names = ["example-cloudtrail-logs"]
  compute          = "none"
}

output "trailgrep" {
  value = module.trailgrep.environment
}

output "service_role_arn" {
  value = module.trailgrep.service_role_arn
}

output "queue_arn" {
  value = module.trailgrep.queue_arn
}
```

Use the region of your log buckets. Then:

```bash
terraform init
terraform plan -out trailgrep.tfplan
terraform apply trailgrep.tfplan
terraform output
```

Read the plan before you apply it. With `compute = "none"` it contains the bucket and
its settings, two queues, the queue policy, the service role with its policy, and an
instance profile. The role trusts EC2, so that an instance you launch yourself with
that profile can run Trailgrep.

If a log bucket uses SSE-KMS with your own key, add
`log_bucket_kms_key_arns = ["arn:aws:kms:..."]` with the key ARN.

## Step 2: send bucket notifications to the queue

There are two ways, and the choice matters.

**Let Terraform do it.** Set `manage_bucket_notifications = true`. Add
`notification_filter_prefix = "AWSLogs/"` to announce only keys under that prefix.

> **Warning** Terraform's bucket notification resource owns the whole notification
> configuration of a bucket and removes entries it does not know about. Use this only
> on buckets that have no other notifications.

**Do it yourself.** Leave the setting `false`, which is the default, and add the
notification with the AWS CLI, merging it with what the bucket already has.
[AWS setup with the AWS CLI](aws-manual-cli.md) shows the commands. Use the `queue_arn`
output as the destination.

## Step 3: add compute (optional)

Create the two secrets first, outside Terraform, so that their values never enter the
Terraform state:

```bash
aws secretsmanager create-secret --name trailgrep/secret-key \
  --secret-string "$(openssl rand -hex 32)" --query ARN --output text
aws secretsmanager create-secret --name trailgrep/admin-api-key \
  --secret-string "tgk_$(openssl rand -hex 16)" --query ARN --output text
```

Each command prints an ARN. Then choose one of the options below and replace the module
block.

### ECS Fargate

```text
module "trailgrep" {
  source = "../trailgrep/deploy/terraform/aws"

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

This adds an ECS cluster and a service with one task of two containers, an EFS file
system for `trailgrep.db`, a security group that accepts port 8280 from
`allowed_cidr_blocks` only, a log group, and a task execution role for pulling the
image and reading the secrets. The default task size is 4 vCPU and 16 GB on ARM64; see
[Sizing](sizing.md). To put a load balancer in front, pass
`load_balancer_target_group_arn`.

### Single EC2 instance

```text
module "trailgrep" {
  source = "../trailgrep/deploy/terraform/aws"

  log_bucket_names = ["example-cloudtrail-logs"]

  compute             = "ec2"
  vpc_id              = "vpc-0123456789abcdef0"
  subnet_ids          = ["subnet-0123456789abcdef0"]
  allowed_cidr_blocks = ["10.0.0.0/16"]

  trailgrep_image             = "111122223333.dkr.ecr.us-east-1.amazonaws.com/trailgrep:0.1.0"
  ecr_repository_arns      = ["arn:aws:ecr:us-east-1:111122223333:repository/trailgrep"]
  secret_key_secret_arn    = "arn:aws:secretsmanager:us-east-1:111122223333:secret:trailgrep/secret-key-AbCdEf"
  admin_api_key_secret_arn = "arn:aws:secretsmanager:us-east-1:111122223333:secret:trailgrep/admin-api-key-AbCdEf"

  ec2_instance_type  = "m7g.xlarge"
  ec2_data_volume_gb = 200
}
```

This adds one Amazon Linux 2023 instance with a separate, encrypted EBS data volume
mounted at `/var/lib/trailgrep`. A user-data script installs Docker, reads the two secrets
and starts both containers as systemd services. The instance requires IMDSv2, has no
SSH key and no Session Manager policy; add the access your organization uses.

### EKS with the Helm chart

```text
module "trailgrep" {
  source = "../trailgrep/deploy/terraform/aws"

  log_bucket_names = ["example-cloudtrail-logs"]

  compute               = "none"
  eks_oidc_provider_arn = "arn:aws:iam::111122223333:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"
  eks_service_account   = "trailgrep/trailgrep"
}
```

The service role then trusts one Kubernetes service account, written as
`namespace/name`. Install the chart in `deploy/helm/trailgrep` with the outputs of the
module:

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

The chart was linted and rendered with `helm lint` and `helm template`; it was not
installed on a cluster. Its README lists every value and shows how to create the
Secret named in `existingSecret`.

## Log buckets in other accounts

Apply the second module with credentials for the log account:

```text
module "log_access" {
  source = "../trailgrep/deploy/terraform/aws-log-source"

  trailgrep_role_arn = "arn:aws:iam::111122223333:role/trailgrep-service"
  external_id     = var.external_id
  log_bucket_name = "example-org-cloudtrail"
}
```

Generate the external id with `openssl rand -hex 16` and pass it as a sensitive
variable. It must be 16 to 128 characters. Then, in the Trailgrep account, add the
module's `role_arn` output to the main module:

```text
  log_source_role_arns = ["arn:aws:iam::444455556666:role/trailgrep-log-access"]
```

Both sides are needed: the log-source module lets the role be assumed, and the main
module lets the service role assume it. The folder
`deploy/terraform/aws/examples/cross-account-logs` applies both modules in one
configuration with two providers.

## Variables you are most likely to set

| Variable | Default | Meaning |
|---|---|---|
| `name` | `"trailgrep"` | Prefix for resource names |
| `log_bucket_names` | `[]` | Log buckets in this account, read-only |
| `log_bucket_kms_key_arns` | `[]` | KMS keys of encrypted log buckets |
| `log_source_role_arns` | `[]` | Roles in other accounts the service may assume |
| `index_bucket_name` | generated | Name of the index bucket |
| `index_bucket_kms_key_arn` | `null` | Your own key for the index bucket. `null` means SSE-S3 |
| `manage_bucket_notifications` | `false` | Create the notification on each log bucket |
| `compute` | `"none"` | `ecs`, `ec2` or `none` |
| `allowed_cidr_blocks` | `[]` | Ranges that may reach port 8280. `0.0.0.0/0` is rejected |
| `ecs_cpu`, `ecs_memory` | `4096`, `16384` | Fargate task size |
| `ec2_instance_type`, `ec2_data_volume_gb` | `"m7g.xlarge"`, `200` | EC2 size |

The module's README lists all 36 variables. Every variable has a description, and all
except the booleans and `tags` have a validation rule, so a wrong value fails at plan
time with a message that says what is expected.

## Outputs

| Output | Meaning |
|---|---|
| `index_bucket_name`, `index_bucket_arn` | The index bucket |
| `index_root_uri` | Value for `QW_METASTORE_URI` and `QW_DEFAULT_INDEX_ROOT_URI` |
| `objstore_url` | Value for `TRAILGREP_OBJSTORE_URL` |
| `environment` | The settings above as one map |
| `service_role_arn`, `service_role_name` | The service role |
| `queue_url`, `queue_arn` | The notification queue |
| `dead_letter_queue_url`, `dead_letter_queue_arn` | The dead-letter queue |
| `security_group_id` | Security group of the service |
| `ecs_cluster_name`, `ecs_service_name`, `log_group_name` | With `compute = "ecs"` |
| `instance_profile_name` | Instance profile of the service role, for an EC2 instance. `null` with `ecs` or an EKS service account |
| `ec2_instance_id`, `ec2_private_ip`, `ec2_data_volume_id` | With `compute = "ec2"` |

## Remove

```bash
terraform destroy
```

The index bucket is not deleted while it holds objects. To let `terraform destroy`
delete the index too, set `index_bucket_force_destroy = true` and apply before you
destroy. That removes your index for good.

## Next

- [Connect your first source](first-source.md)
- [AWS troubleshooting](aws-troubleshooting.md)
