# Example: Trailgrep on one EC2 instance, reading two log buckets, one of them encrypted
# with a customer managed KMS key.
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
  description = "VPC for the instance."
  type        = string
}

variable "subnet_id" {
  description = "Subnet for the instance, with a route to S3, SQS, Secrets Manager and the image registry."
  type        = string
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

variable "log_bucket_kms_key_arn" {
  description = "KMS key that encrypts the VPC flow log bucket."
  type        = string
}

module "trailgrep" {
  source = "../.."

  name = "trailgrep"

  log_bucket_names        = ["example-cloudtrail-logs", "example-vpc-flow-logs"]
  log_bucket_kms_key_arns = [var.log_bucket_kms_key_arn]

  compute             = "ec2"
  vpc_id              = var.vpc_id
  subnet_ids          = [var.subnet_id]
  allowed_cidr_blocks = ["10.0.0.0/16"]

  # Graviton instance and the arm64 Amazon Linux 2023 AMI (the module's defaults).
  ec2_instance_type  = "m7g.xlarge"
  ec2_data_volume_gb = 200

  trailgrep_image             = var.trailgrep_image
  ecr_repository_arns      = [var.ecr_repository_arn]
  secret_key_secret_arn    = var.secret_key_secret_arn
  admin_api_key_secret_arn = var.admin_api_key_secret_arn
}

output "instance_id" {
  description = "The instance that runs both containers."
  value       = module.trailgrep.ec2_instance_id
}

output "private_ip" {
  description = "Open http://<this address>:8280 from inside the VPC."
  value       = module.trailgrep.ec2_private_ip
}

output "queue_arn" {
  description = "Destination for the event notification of each log bucket."
  value       = module.trailgrep.queue_arn
}
