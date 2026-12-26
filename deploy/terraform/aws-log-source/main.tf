# Grants Trailgrep read-only access to one log bucket in this account.
#
# Apply it in the account that owns the bucket, with the provider set to the bucket's
# region. It creates:
#   - a role that only the Trailgrep service role can assume, and only with the external id;
#   - optionally a queue and a dead-letter queue for the bucket's object-created events.
#
# Status on 24 December 2026: validated structurally (tests/deploy), never applied.

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.40, < 7.0"
    }
  }
}

data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

locals {
  account_id        = data.aws_caller_identity.current.account_id
  partition         = data.aws_partition.current.partition
  trailgrep_account_id = split(":", var.trailgrep_role_arn)[4]
  log_bucket_arn    = "arn:${local.partition}:s3:::${var.log_bucket_name}"
  log_object_arn    = "arn:${local.partition}:s3:::${var.log_bucket_name}/${var.log_bucket_prefix}*"
  tags              = merge({ "app" = "trailgrep" }, var.tags)
}

# ------------------------------------------------------------------ the role

data "aws_iam_policy_document" "assume" {
  statement {
    sid     = "TrailgrepServiceRoleWithExternalId"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    # The account is the principal and the condition narrows it to one role. Unlike a
    # role ARN used as the principal, this keeps working if the role is recreated.
    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.trailgrep_account_id}:root"]
    }

    condition {
      test     = "ArnEquals"
      variable = "aws:PrincipalArn"
      values   = [var.trailgrep_role_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "sts:ExternalId"
      values   = [var.external_id]
    }
  }
}

resource "aws_iam_role" "log_access" {
  name                 = var.name
  description          = "Read-only access for Trailgrep to the log bucket ${var.log_bucket_name}."
  assume_role_policy   = data.aws_iam_policy_document.assume.json
  max_session_duration = 3600
  tags                 = local.tags
}

data "aws_iam_policy_document" "log_access" {
  statement {
    sid       = "ListLogBucket"
    effect    = "Allow"
    actions   = ["s3:ListBucket"]
    resources = [local.log_bucket_arn]

    dynamic "condition" {
      for_each = var.log_bucket_prefix == "" ? [] : [1]

      content {
        test     = "StringLike"
        variable = "s3:prefix"
        values   = ["${var.log_bucket_prefix}*"]
      }
    }
  }

  statement {
    sid       = "ReadLogObjects"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = [local.log_object_arn]
  }

  dynamic "statement" {
    for_each = length(var.kms_key_arns) > 0 ? [1] : []

    content {
      sid       = "DecryptLogObjects"
      effect    = "Allow"
      actions   = ["kms:Decrypt"]
      resources = var.kms_key_arns

      condition {
        test     = "StringLike"
        variable = "kms:ViaService"
        values   = ["s3.*.amazonaws.com"]
      }
    }
  }

  dynamic "statement" {
    for_each = var.create_queue ? [1] : []

    content {
      sid    = "ConsumeLogEventsQueue"
      effect = "Allow"
      actions = [
        "sqs:ReceiveMessage",
        "sqs:DeleteMessage",
        "sqs:ChangeMessageVisibility",
        "sqs:GetQueueAttributes",
      ]
      resources = [aws_sqs_queue.events[0].arn]
    }
  }
}

resource "aws_iam_role_policy" "log_access" {
  name   = "${var.name}-read"
  role   = aws_iam_role.log_access.id
  policy = data.aws_iam_policy_document.log_access.json
}

# ---------------------------------------------------------------- the queues

resource "aws_sqs_queue" "dead_letter" {
  count = var.create_queue ? 1 : 0

  name                      = "${var.name}-events-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
  tags                      = local.tags
}

resource "aws_sqs_queue" "events" {
  count = var.create_queue ? 1 : 0

  name                       = "${var.name}-events"
  visibility_timeout_seconds = 300
  message_retention_seconds  = 345600
  receive_wait_time_seconds  = 20
  sqs_managed_sse_enabled    = true
  tags                       = local.tags

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.dead_letter[0].arn
    maxReceiveCount     = 5
  })
}

resource "aws_sqs_queue_redrive_allow_policy" "dead_letter" {
  count = var.create_queue ? 1 : 0

  queue_url = aws_sqs_queue.dead_letter[0].id

  redrive_allow_policy = jsonencode({
    redrivePermission = "byQueue"
    sourceQueueArns   = [aws_sqs_queue.events[0].arn]
  })
}

data "aws_iam_policy_document" "queue" {
  count = var.create_queue ? 1 : 0

  statement {
    sid       = "AllowLogBucketNotifications"
    effect    = "Allow"
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.events[0].arn]

    principals {
      type        = "Service"
      identifiers = ["s3.amazonaws.com"]
    }

    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [local.log_bucket_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }

  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["sqs:*"]
    resources = [aws_sqs_queue.events[0].arn]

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
  count = var.create_queue ? 1 : 0

  queue_url = aws_sqs_queue.events[0].id
  policy    = data.aws_iam_policy_document.queue[0].json
}

resource "aws_s3_bucket_notification" "log" {
  count = var.create_queue && var.manage_bucket_notification ? 1 : 0

  bucket = var.log_bucket_name

  queue {
    id            = "${var.name}-object-created"
    queue_arn     = aws_sqs_queue.events[0].arn
    events        = ["s3:ObjectCreated:*"]
    filter_prefix = var.log_bucket_prefix == "" ? null : var.log_bucket_prefix
  }

  depends_on = [aws_sqs_queue_policy.events]
}
