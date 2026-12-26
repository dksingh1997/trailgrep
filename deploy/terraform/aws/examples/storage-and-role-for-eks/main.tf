# Example: storage, queue and role only, for a service that runs on EKS with the Helm
# chart in deploy/helm/trailgrep. The role trusts one Kubernetes service account (IRSA).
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

variable "region" {
  description = "Region of the EKS cluster and the log buckets."
  type        = string
  default     = "us-east-1"
}

variable "eks_oidc_provider_arn" {
  description = "ARN of the cluster's IAM OIDC provider."
  type        = string
}

module "trailgrep" {
  source = "../.."

  name             = "trailgrep"
  log_bucket_names = ["example-cloudtrail-logs"]

  compute               = "none"
  eks_oidc_provider_arn = var.eks_oidc_provider_arn
  eks_service_account   = "trailgrep/trailgrep"
}

output "service_role_arn" {
  description = "Set serviceAccount.roleArn in the Helm values to this."
  value       = module.trailgrep.service_role_arn
}

output "environment" {
  description = "Set these in the Helm values (objectStoreUrl and quickwit.indexRootUri)."
  value       = module.trailgrep.environment
}

output "queue_arn" {
  description = "Destination for the event notification of each log bucket."
  value       = module.trailgrep.queue_arn
}
