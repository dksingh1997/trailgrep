# The index bucket. Quickwit writes its metastore and index splits under indexes/ and
# Trailgrep writes collect buffers under collect/. Nothing else should use this bucket.

resource "aws_s3_bucket" "index" {
  bucket        = local.index_bucket_name
  force_destroy = var.index_bucket_force_destroy
  tags          = local.tags
}

# ACLs off: every object belongs to the bucket owner and access is decided by policies only.
resource "aws_s3_bucket_ownership_controls" "index" {
  bucket = aws_s3_bucket.index.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "index" {
  bucket = aws_s3_bucket.index.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Versioning stays off on purpose. Quickwit merges small splits into larger ones and
# deletes the originals; with versioning on, every deleted split would be kept as a
# noncurrent version and the bucket would grow without bound.
resource "aws_s3_bucket_versioning" "index" {
  bucket = aws_s3_bucket.index.id

  versioning_configuration {
    status = "Disabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "index" {
  bucket = aws_s3_bucket.index.id

  rule {
    bucket_key_enabled = var.index_bucket_kms_key_arn != null

    apply_server_side_encryption_by_default {
      sse_algorithm     = var.index_bucket_kms_key_arn == null ? "AES256" : "aws:kms"
      kms_master_key_id = var.index_bucket_kms_key_arn
    }
  }
}

# Split uploads are multipart. An upload interrupted by a restart leaves parts behind
# that are billed but never visible; this rule removes them.
resource "aws_s3_bucket_lifecycle_configuration" "index" {
  bucket = aws_s3_bucket.index.id

  rule {
    id     = "abort-incomplete-multipart-uploads"
    status = "Enabled"

    filter {}

    abort_incomplete_multipart_upload {
      days_after_initiation = var.incomplete_upload_days
    }
  }
}

data "aws_iam_policy_document" "index_bucket" {
  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]
    resources = [
      aws_s3_bucket.index.arn,
      "${aws_s3_bucket.index.arn}/*",
    ]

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

resource "aws_s3_bucket_policy" "index" {
  bucket = aws_s3_bucket.index.id
  policy = data.aws_iam_policy_document.index_bucket.json

  depends_on = [aws_s3_bucket_public_access_block.index]
}
