# Trailgrep on AWS: everything a production install in your own account needs.
#
#   storage.tf      index bucket
#   queue.tf        queue, dead-letter queue and the policy that lets S3 announce new objects
#   iam.tf          service role with least privilege
#   compute_ecs.tf  option: one Fargate task with two containers
#   compute_ec2.tf  option: one EC2 instance set up by a user-data script
#
# Status on 24 December 2026: validated structurally (tests/deploy), never applied.

data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

data "aws_region" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  region     = data.aws_region.current.name

  tags = merge({ "app" = "trailgrep", "trailgrep:stack" = var.name }, var.tags)

  index_bucket_name = coalesce(var.index_bucket_name, "${var.name}-index-${local.account_id}-${local.region}")

  # One bucket, two prefixes: Quickwit's metastore and splits, and Trailgrep's collect buffers.
  index_root_uri = "s3://${aws_s3_bucket.index.id}/indexes"
  objstore_url   = "s3://${aws_s3_bucket.index.id}/collect"

  log_bucket_arns = [for bucket in var.log_bucket_names : "arn:${local.partition}:s3:::${bucket}"]
  log_object_arns = [for bucket in var.log_bucket_names : "arn:${local.partition}:s3:::${bucket}/*"]

  create_ecs     = var.compute == "ecs"
  create_ec2     = var.compute == "ec2"
  create_compute = local.create_ecs || local.create_ec2
  create_irsa    = var.eks_oidc_provider_arn != null

  # An instance profile lets an EC2 instance run as the service role. The module makes
  # one for its own instance, and also when it creates no compute and no Kubernetes
  # trust, so that an instance you launch yourself can use the role.
  create_instance_profile = local.create_ec2 || (!local.create_compute && !local.create_irsa)

  # Secrets the containers read at start. compact() drops the ones that are not set.
  secret_arns = compact([
    var.secret_key_secret_arn,
    var.admin_api_key_secret_arn,
    var.metastore_uri_secret_arn,
  ])

  # "oidc.eks.<region>.amazonaws.com/id/<id>", the prefix of the IRSA condition keys.
  eks_oidc_issuer   = local.create_irsa ? replace(var.eks_oidc_provider_arn, "/^.*:oidc-provider\\//", "") : ""
  eks_namespace     = split("/", var.eks_service_account)[0]
  eks_account_name  = split("/", var.eks_service_account)[1]
  api_port          = 8280
  engine_port       = 7280
  container_uid     = 10001
  trailgrep_data_dir   = "/var/lib/trailgrep"
  quickwit_data_dir = "/quickwit/qwdata"
}
