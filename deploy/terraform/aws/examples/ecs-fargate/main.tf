# Example: Trailgrep on ECS Fargate, reading one CloudTrail bucket in the same account.
#
# Before you apply, create the two secrets (see ../../README.md, "Secrets") and push the
# Trailgrep image to a registry the task can pull from.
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
  description = "Region to deploy into. Use the region of your log buckets."
  type        = string
  default     = "us-east-1"
}

variable "vpc_id" {
  description = "VPC for the Fargate task."
  type        = string
}

variable "private_subnet_ids" {
  description = "Private subnets with a route to S3, SQS, Secrets Manager and the image registry."
  type        = list(string)
}

variable "trailgrep_image" {
  description = "Trailgrep image with a tag, for example 111122223333.dkr.ecr.us-east-1.amazonaws.com/trailgrep:0.1.0."
  type        = string
}

variable "ecr_repository_arn" {
  description = "ARN of the ECR repository that holds the Trailgrep image."
  type        = string
}

variable "secret_key_secret_arn" {
  description = "Secrets Manager ARN of the TRAILGREP_SECRET_KEY value."
  type        = string
}

variable "admin_api_key_secret_arn" {
  description = "Secrets Manager ARN of the TRAILGREP_ADMIN_API_KEY value."
  type        = string
}

module "trailgrep" {
  source = "../.."

  name = "trailgrep"

  # Logs to read. The module grants s3:ListBucket and s3:GetObject on these, nothing else.
  log_bucket_names           = ["example-cloudtrail-logs"]
  notification_filter_prefix = "AWSLogs/"

  # Let Terraform wire the bucket to the queue. Only safe when the bucket has no other
  # event notifications; see the README.
  manage_bucket_notifications = true

  compute             = "ecs"
  vpc_id              = var.vpc_id
  subnet_ids          = var.private_subnet_ids
  allowed_cidr_blocks = ["10.0.0.0/16"]

  trailgrep_image             = var.trailgrep_image
  ecr_repository_arns      = [var.ecr_repository_arn]
  secret_key_secret_arn    = var.secret_key_secret_arn
  admin_api_key_secret_arn = var.admin_api_key_secret_arn

  # About 250 GB of logs a day. See docs/site/getting-started/sizing.md.
  ecs_cpu    = 4096
  ecs_memory = 16384

  tags = {
    environment = "production"
  }
}

output "service_role_arn" {
  description = "Role the task runs as."
  value       = module.trailgrep.service_role_arn
}

output "index_bucket_name" {
  description = "Bucket that holds the search index."
  value       = module.trailgrep.index_bucket_name
}

output "queue_url" {
  description = "Queue that receives object-created notifications."
  value       = module.trailgrep.queue_url
}

output "log_group_name" {
  description = "Where the containers write their output."
  value       = module.trailgrep.log_group_name
}
