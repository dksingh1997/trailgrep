# New log objects announce themselves: each log bucket sends an S3 event notification
# for every created object to this queue, and the service reads the queue. Messages that
# fail repeatedly move to the dead-letter queue instead of blocking the others.
#
# S3 can only notify a queue in the bucket's own region. For buckets in another region
# or account, use the aws-log-source module, which creates a queue next to the bucket.

resource "aws_sqs_queue" "dead_letter" {
  name                      = "${var.name}-log-events-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
  tags                      = local.tags
}

resource "aws_sqs_queue" "events" {
  name                       = "${var.name}-log-events"
  visibility_timeout_seconds = var.queue_visibility_timeout_seconds
  message_retention_seconds  = var.queue_message_retention_seconds
  receive_wait_time_seconds  = 20
  sqs_managed_sse_enabled    = true
  tags                       = local.tags

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.dead_letter.arn
    maxReceiveCount     = var.dlq_max_receive_count
  })
}

# Only the events queue may use the dead-letter queue.
resource "aws_sqs_queue_redrive_allow_policy" "dead_letter" {
  queue_url = aws_sqs_queue.dead_letter.id

  redrive_allow_policy = jsonencode({
    redrivePermission = "byQueue"
    sourceQueueArns   = [aws_sqs_queue.events.arn]
  })
}

data "aws_iam_policy_document" "queue" {
  # S3 may send to the queue, but only on behalf of the named log buckets in this account.
  dynamic "statement" {
    for_each = length(var.log_bucket_names) > 0 ? [1] : []

    content {
      sid       = "AllowLogBucketNotifications"
      effect    = "Allow"
      actions   = ["sqs:SendMessage"]
      resources = [aws_sqs_queue.events.arn]

      principals {
        type        = "Service"
        identifiers = ["s3.amazonaws.com"]
      }

      condition {
        test     = "ArnLike"
        variable = "aws:SourceArn"
        values   = local.log_bucket_arns
      }

      condition {
        test     = "StringEquals"
        variable = "aws:SourceAccount"
        values   = [local.account_id]
      }
    }
  }

  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["sqs:*"]
    resources = [aws_sqs_queue.events.arn]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_sqs_queue_policy" "events" {
  queue_url = aws_sqs_queue.events.id
  policy    = data.aws_iam_policy_document.queue.json
}

# Optional. An aws_s3_bucket_notification resource owns the whole notification
# configuration of its bucket, so it is created only when you ask for it.
resource "aws_s3_bucket_notification" "log" {
  for_each = var.manage_bucket_notifications ? toset(var.log_bucket_names) : toset([])

  bucket = each.value

  queue {
    id            = "${var.name}-object-created"
    queue_arn     = aws_sqs_queue.events.arn
    events        = ["s3:ObjectCreated:*"]
    filter_prefix = var.notification_filter_prefix == "" ? null : var.notification_filter_prefix
  }

  # S3 checks that it may send to the queue when the notification is created.
  depends_on = [aws_sqs_queue_policy.events]
}
