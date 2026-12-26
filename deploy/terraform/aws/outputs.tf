output "index_bucket_name" {
  description = "Name of the S3 bucket that holds the search index and collect buffers."
  value       = aws_s3_bucket.index.id
}

output "index_bucket_arn" {
  description = "ARN of the index bucket."
  value       = aws_s3_bucket.index.arn
}

output "index_root_uri" {
  description = "S3 URI for Quickwit: use it for QW_METASTORE_URI and QW_DEFAULT_INDEX_ROOT_URI."
  value       = local.index_root_uri
}

output "objstore_url" {
  description = "S3 URL for Trailgrep's own objects: use it for TRAILGREP_OBJSTORE_URL."
  value       = local.objstore_url
}

output "service_role_arn" {
  description = "ARN of the service role. Give it to the aws-log-source module in other accounts, and to the Helm chart as the service account annotation."
  value       = aws_iam_role.service.arn
}

output "service_role_name" {
  description = "Name of the service role."
  value       = aws_iam_role.service.name
}

output "queue_url" {
  description = "URL of the queue that receives S3 object-created notifications from the log buckets."
  value       = aws_sqs_queue.events.url
}

output "queue_arn" {
  description = "ARN of the queue. Use it as the destination of each log bucket's event notification."
  value       = aws_sqs_queue.events.arn
}

output "dead_letter_queue_url" {
  description = "URL of the dead-letter queue. Messages here are notifications that failed repeatedly."
  value       = aws_sqs_queue.dead_letter.url
}

output "dead_letter_queue_arn" {
  description = "ARN of the dead-letter queue."
  value       = aws_sqs_queue.dead_letter.arn
}

output "environment" {
  description = "Settings for running the service yourself (compute = none): pass them to the Helm chart or the systemd units."
  value = {
    TRAILGREP_OBJSTORE_URL       = local.objstore_url
    QW_METASTORE_URI          = local.index_root_uri
    QW_DEFAULT_INDEX_ROOT_URI = local.index_root_uri
    AWS_REGION                = local.region
  }
}

output "security_group_id" {
  description = "Security group of the service (null when compute is none). Allow your load balancer to reach port 8280 in it."
  value       = local.create_compute ? aws_security_group.service[0].id : null
}

output "ecs_cluster_name" {
  description = "Name of the ECS cluster (null unless compute is ecs)."
  value       = local.create_ecs ? aws_ecs_cluster.trailgrep[0].name : null
}

output "ecs_service_name" {
  description = "Name of the ECS service (null unless compute is ecs)."
  value       = local.create_ecs ? aws_ecs_service.trailgrep[0].name : null
}

output "log_group_name" {
  description = "CloudWatch Logs group with the output of both containers (null unless compute is ecs)."
  value       = local.create_ecs ? aws_cloudwatch_log_group.trailgrep[0].name : null
}

output "instance_profile_name" {
  description = "Instance profile for the service role (null with compute ecs, or when the role is for a Kubernetes service account). Attach it to an EC2 instance that runs Trailgrep."
  value       = local.create_instance_profile ? aws_iam_instance_profile.service[0].name : null
}

output "ec2_instance_id" {
  description = "Id of the instance (null unless compute is ec2)."
  value       = local.create_ec2 ? aws_instance.trailgrep[0].id : null
}

output "ec2_private_ip" {
  description = "Private IP address of the instance (null unless compute is ec2). The API listens on port 8280."
  value       = local.create_ec2 ? aws_instance.trailgrep[0].private_ip : null
}

output "ec2_data_volume_id" {
  description = "Id of the EBS volume mounted at /var/lib/trailgrep (null unless compute is ec2). Snapshot it for backups."
  value       = local.create_ec2 ? aws_ebs_volume.data[0].id : null
}
