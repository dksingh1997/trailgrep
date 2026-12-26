output "role_arn" {
  description = "ARN of the read-only role. Add it to log_source_role_arns of the aws module, and enter it with the external id when you add the storage account in Trailgrep."
  value       = aws_iam_role.log_access.arn
}

output "log_bucket_name" {
  description = "The log bucket this role can read."
  value       = var.log_bucket_name
}

output "queue_url" {
  description = "URL of the queue that receives the bucket's object-created notifications (null when create_queue is false)."
  value       = var.create_queue ? aws_sqs_queue.events[0].url : null
}

output "queue_arn" {
  description = "ARN of the queue. Use it as the destination of the bucket's event notification (null when create_queue is false)."
  value       = var.create_queue ? aws_sqs_queue.events[0].arn : null
}

output "dead_letter_queue_url" {
  description = "URL of the dead-letter queue (null when create_queue is false)."
  value       = var.create_queue ? aws_sqs_queue.dead_letter[0].url : null
}
