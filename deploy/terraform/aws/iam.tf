# The service role: the one identity both containers run as.
#
# What it may do, and nothing more:
#   log buckets    s3:ListBucket and s3:GetObject (read only)
#   log KMS keys   kms:Decrypt, through S3 only
#   index bucket   read and write objects, list the bucket
#   its queue      receive and delete messages
#   other accounts assume the listed log-source roles
#
# Every policy below is an aws_iam_policy_document so that tests/deploy can read the
# statements and check them.

# ------------------------------------------------------------- who may assume it

data "aws_iam_policy_document" "service_assume" {
  dynamic "statement" {
    for_each = local.create_ecs ? [1] : []

    content {
      sid     = "EcsTasks"
      effect  = "Allow"
      actions = ["sts:AssumeRole"]

      principals {
        type        = "Service"
        identifiers = ["ecs-tasks.amazonaws.com"]
      }

      condition {
        test     = "StringEquals"
        variable = "aws:SourceAccount"
        values   = [local.account_id]
      }

      condition {
        test     = "ArnLike"
        variable = "aws:SourceArn"
        values   = ["arn:${local.partition}:ecs:${local.region}:${local.account_id}:*"]
      }
    }
  }

  dynamic "statement" {
    for_each = local.create_instance_profile ? [1] : []

    content {
      sid     = "Ec2Instance"
      effect  = "Allow"
      actions = ["sts:AssumeRole"]

      principals {
        type        = "Service"
        identifiers = ["ec2.amazonaws.com"]
      }
    }
  }

  dynamic "statement" {
    for_each = local.create_irsa ? [1] : []

    content {
      sid     = "EksServiceAccount"
      effect  = "Allow"
      actions = ["sts:AssumeRoleWithWebIdentity"]

      principals {
        type        = "Federated"
        identifiers = [var.eks_oidc_provider_arn]
      }

      condition {
        test     = "StringEquals"
        variable = "${local.eks_oidc_issuer}:sub"
        values   = ["system:serviceaccount:${local.eks_namespace}:${local.eks_account_name}"]
      }

      condition {
        test     = "StringEquals"
        variable = "${local.eks_oidc_issuer}:aud"
        values   = ["sts.amazonaws.com"]
      }
    }
  }
}

resource "aws_iam_role" "service" {
  name               = "${var.name}-service"
  description        = "Trailgrep service role: reads log buckets, writes the index bucket, reads its queue."
  assume_role_policy = data.aws_iam_policy_document.service_assume.json
  tags               = local.tags
}

# ---------------------------------------------------------------- what it may do

data "aws_iam_policy_document" "service" {
  # Read-only access to the log buckets.
  dynamic "statement" {
    for_each = length(var.log_bucket_names) > 0 ? [1] : []

    content {
      sid       = "ListLogBuckets"
      effect    = "Allow"
      actions   = ["s3:ListBucket"]
      resources = local.log_bucket_arns
    }
  }

  dynamic "statement" {
    for_each = length(var.log_bucket_names) > 0 ? [1] : []

    content {
      sid       = "ReadLogObjects"
      effect    = "Allow"
      actions   = ["s3:GetObject"]
      resources = local.log_object_arns
    }
  }

  # Decrypt log objects that are encrypted with customer managed keys, through S3 only.
  dynamic "statement" {
    for_each = length(var.log_bucket_kms_key_arns) > 0 ? [1] : []

    content {
      sid       = "DecryptLogObjects"
      effect    = "Allow"
      actions   = ["kms:Decrypt"]
      resources = var.log_bucket_kms_key_arns

      condition {
        test     = "StringLike"
        variable = "kms:ViaService"
        values   = ["s3.*.amazonaws.com"]
      }
    }
  }

  # Read and write the index bucket. The action list is what Quickwit documents.
  statement {
    sid       = "ListIndexBucket"
    effect    = "Allow"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.index.arn]
  }

  statement {
    sid    = "ReadWriteIndexObjects"
    effect = "Allow"
    actions = [
      "s3:GetObject",
      "s3:PutObject",
      "s3:DeleteObject",
      "s3:AbortMultipartUpload",
      "s3:ListMultipartUploadParts",
    ]
    resources = ["${aws_s3_bucket.index.arn}/*"]
  }

  dynamic "statement" {
    for_each = var.index_bucket_kms_key_arn != null ? [1] : []

    content {
      sid    = "UseIndexBucketKey"
      effect = "Allow"
      actions = [
        "kms:Decrypt",
        "kms:GenerateDataKey",
      ]
      resources = [var.index_bucket_kms_key_arn]

      condition {
        test     = "StringLike"
        variable = "kms:ViaService"
        values   = ["s3.*.amazonaws.com"]
      }
    }
  }

  # Receive and delete on its own queue. ChangeMessageVisibility lets a worker extend
  # the timeout of a large file; GetQueueAttributes reports the backlog.
  statement {
    sid    = "ConsumeLogEventsQueue"
    effect = "Allow"
    actions = [
      "sqs:ReceiveMessage",
      "sqs:DeleteMessage",
      "sqs:ChangeMessageVisibility",
      "sqs:GetQueueAttributes",
    ]
    resources = [aws_sqs_queue.events.arn]
  }

  # Assume the read-only roles that other accounts created with the aws-log-source module.
  dynamic "statement" {
    for_each = length(var.log_source_role_arns) > 0 ? [1] : []

    content {
      sid       = "AssumeLogSourceRoles"
      effect    = "Allow"
      actions   = ["sts:AssumeRole"]
      resources = var.log_source_role_arns
    }
  }
}

resource "aws_iam_role_policy" "service" {
  name   = "${var.name}-service"
  role   = aws_iam_role.service.id
  policy = data.aws_iam_policy_document.service.json
}

# ---------------------------------------------- start-up access (images, secrets)

# What is needed to start the containers, kept apart from what the service may do while
# it runs. On ECS this belongs to the task execution role, which the containers cannot
# use. On EC2 there is only one role, so the same statements are attached to it.
data "aws_iam_policy_document" "startup" {
  count = local.create_compute ? 1 : 0

  dynamic "statement" {
    for_each = length(local.secret_arns) > 0 ? [1] : []

    content {
      sid       = "ReadStartupSecrets"
      effect    = "Allow"
      actions   = ["secretsmanager:GetSecretValue"]
      resources = local.secret_arns
    }
  }

  dynamic "statement" {
    for_each = local.create_ecs ? [1] : []

    content {
      sid    = "WriteServiceLogs"
      effect = "Allow"
      actions = [
        "logs:CreateLogStream",
        "logs:PutLogEvents",
      ]
      resources = ["${aws_cloudwatch_log_group.trailgrep[0].arn}:*"]
    }
  }

  dynamic "statement" {
    for_each = length(var.ecr_repository_arns) > 0 ? [1] : []

    content {
      sid    = "PullImages"
      effect = "Allow"
      actions = [
        "ecr:BatchCheckLayerAvailability",
        "ecr:BatchGetImage",
        "ecr:GetDownloadUrlForLayer",
      ]
      resources = var.ecr_repository_arns
    }
  }

  # ecr:GetAuthorizationToken does not support resource-level permissions, so AWS
  # requires "*" here. It returns a registry login token and reads no data.
  dynamic "statement" {
    for_each = length(var.ecr_repository_arns) > 0 ? [1] : []

    content {
      sid       = "RegistryLogin"
      effect    = "Allow"
      actions   = ["ecr:GetAuthorizationToken"]
      resources = ["*"]
    }
  }
}

data "aws_iam_policy_document" "ecs_execution_assume" {
  count = local.create_ecs ? 1 : 0

  statement {
    sid     = "EcsTasks"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "ecs_execution" {
  count = local.create_ecs ? 1 : 0

  name               = "${var.name}-ecs-execution"
  description        = "Lets ECS start the Trailgrep task: pull images, read start-up secrets, write logs."
  assume_role_policy = data.aws_iam_policy_document.ecs_execution_assume[0].json
  tags               = local.tags
}

resource "aws_iam_role_policy" "ecs_execution" {
  count = local.create_ecs ? 1 : 0

  name   = "${var.name}-startup"
  role   = aws_iam_role.ecs_execution[0].id
  policy = data.aws_iam_policy_document.startup[0].json
}

resource "aws_iam_role_policy" "ec2_startup" {
  count = local.create_ec2 ? 1 : 0

  name   = "${var.name}-startup"
  role   = aws_iam_role.service.id
  policy = data.aws_iam_policy_document.startup[0].json
}
