# Terraform module: log access from another AWS account

Apply this in an AWS account that holds logs when Trailgrep runs in a different account.
It gives the Trailgrep service role read-only access to one log bucket and nothing else.

> **Status, 24 December 2026.** This module was validated structurally and never applied.
> `terraform fmt -check` accepts the files and `tests/deploy` checks brackets, variables,
> references and the IAM statements. `terraform init`, `validate`, `plan` and `apply` were
> not run. Run `terraform plan` and read it before you apply.

## What it creates

| Resource | Purpose |
|---|---|
| IAM role | Trusts exactly one principal, the Trailgrep service role, and only when it presents the external id |
| Role policy | `s3:ListBucket` and `s3:GetObject` on the log bucket (optionally one prefix), `kms:Decrypt` on the listed keys through S3 only, and receive and delete on the queue |
| SQS queue and dead-letter queue | Optional (`create_queue`, default on). Receives the bucket's object-created notifications |
| Queue policy | Lets S3 send to the queue, only for this bucket in this account |
| Bucket notification | Optional (`manage_bucket_notification`, default off) |

The queue is created here, next to the bucket, because S3 can only notify a queue in
the bucket's own region. Trailgrep reads it through the role.

## Why an external id

The role's trust policy names the Trailgrep account and adds two conditions: the caller
must be the Trailgrep service role, and the call must carry the external id. The external
id stops another party who learns the role's ARN from using Trailgrep to read your logs
(the "confused deputy" problem). Treat it as a shared setting, not a password: it is
stored in Terraform state and shown in the IAM console.

## Use

```hcl
module "log_access" {
  source = "./deploy/terraform/aws-log-source"

  trailgrep_role_arn = "arn:aws:iam::111122223333:role/trailgrep-service"
  external_id     = var.external_id # generate one: openssl rand -hex 16
  log_bucket_name = "example-org-cloudtrail"
  kms_key_arns    = []
}
```

Then add the output `role_arn` to `log_source_role_arns` of the `aws` module in the
Trailgrep account, so that the service role is allowed to assume it. Both sides are needed:
this module lets the role be assumed, the `aws` module lets the service assume it.

`deploy/terraform/aws/examples/cross-account-logs` applies both modules together with
two providers.

## Variables

| Name | Default | Purpose |
|---|---|---|
| `trailgrep_role_arn` | required | The Trailgrep service role (output `service_role_arn` of the `aws` module) |
| `external_id` | required | 16 to 128 characters; the same value is entered in Trailgrep |
| `log_bucket_name` | required | The log bucket in this account |
| `log_bucket_prefix` | `""` | Limit access to keys with this prefix |
| `kms_key_arns` | `[]` | Keys that encrypt the log objects |
| `create_queue` | `true` | Create the queue and dead-letter queue |
| `manage_bucket_notification` | `false` | Let Terraform own the bucket's notification configuration |
| `name` | `"trailgrep-log-access"` | Prefix for resource names |
| `tags` | `{}` | Tags for every resource |

## Outputs

| Name | Purpose |
|---|---|
| `role_arn` | Enter this in Trailgrep and in `log_source_role_arns` |
| `log_bucket_name` | The bucket the role can read |
| `queue_url`, `queue_arn` | The notification queue, `null` when `create_queue` is false |
| `dead_letter_queue_url` | The dead-letter queue |

## Things to check

- **KMS key policy.** For a key in this account, the default key policy delegates to IAM
  and the role's policy is enough. A key policy that does not delegate to IAM must name
  the role itself.
- **Bucket policy.** A bucket policy with an explicit Deny (for example one that allows
  only a VPC endpoint) overrides this role. See
  `docs/site/getting-started/aws-troubleshooting.md`.
- **Notifications.** With `manage_bucket_notification = false` you add the notification
  yourself; `docs/site/getting-started/aws-manual-cli.md` has the commands.
