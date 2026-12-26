# Example: Trailgrep runs in one account and reads a log bucket that lives in another.
#
# Two providers: `aws` is the account where Trailgrep runs, `aws.logs` is the account that
# owns the log bucket. The aws-log-source module creates a read-only role there, and the
# main module allows the service role to assume exactly that role.
#
# Status on 24 December 2026: validated structurally, never applied.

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
  region = var.region
}

provider "aws" {
  alias   = "logs"
  region  = var.log_bucket_region
  profile = var.log_account_profile
}

variable "region" {
  description = "Region where Trailgrep runs."
  type        = string
  default     = "us-east-1"
}

variable "log_bucket_region" {
  description = "Region of the log bucket in the other account. The queue is created there, because S3 can only notify a queue in the bucket's own region."
  type        = string
  default     = "us-east-1"
}

variable "log_account_profile" {
  description = "AWS CLI profile with access to the account that owns the log bucket."
  type        = string
}

variable "external_id" {
  description = "External id shared between the role and the storage account in Trailgrep. Generate one with: openssl rand -hex 16"
  type        = string
  sensitive   = true
}

variable "eks_oidc_provider_arn" {
  description = "ARN of the IAM OIDC provider of the EKS cluster that runs Trailgrep."
  type        = string
}

locals {
  name = "trailgrep"

  # The service role's ARN is known before the role exists, which lets each module
  # refer to the other's role without a dependency cycle.
  service_role_arn    = "arn:aws:iam::${data.aws_caller_identity.trailgrep.account_id}:role/${local.name}-service"
  log_source_role_arn = "arn:aws:iam::${data.aws_caller_identity.logs.account_id}:role/${local.name}-log-access"
}

data "aws_caller_identity" "trailgrep" {}

data "aws_caller_identity" "logs" {
  provider = aws.logs
}

module "trailgrep" {
  source = "../.."

  name                 = local.name
  log_source_role_arns = [local.log_source_role_arn]

  compute               = "none"
  eks_oidc_provider_arn = var.eks_oidc_provider_arn
}

module "log_source" {
  source = "../../../aws-log-source"

  providers = {
    aws = aws.logs
  }

  name              = "${local.name}-log-access"
  trailgrep_role_arn   = local.service_role_arn
  external_id       = var.external_id
  log_bucket_name   = "example-org-cloudtrail-logs"
  log_bucket_prefix = "AWSLogs/"
}

output "log_source_role_arn" {
  description = "Enter this role and the external id when you add the storage account in Trailgrep."
  value       = module.log_source.role_arn
}

output "log_source_queue_arn" {
  description = "Destination for the log bucket's event notification."
  value       = module.log_source.queue_arn
}
