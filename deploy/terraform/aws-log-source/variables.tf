variable "name" {
  description = "Prefix for the names of the role and queues this module creates."
  type        = string
  default     = "trailgrep-log-access"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,38}[a-z0-9]$", var.name))
    error_message = "name must be 3 to 40 characters: lowercase letters, digits and hyphens, starting with a letter."
  }
}

variable "trailgrep_role_arn" {
  description = "ARN of the Trailgrep service role in the account where Trailgrep runs (output service_role_arn of the aws module). Only this role may assume the role created here."
  type        = string

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/.+$", var.trailgrep_role_arn))
    error_message = "trailgrep_role_arn must be an IAM role ARN such as arn:aws:iam::111122223333:role/trailgrep-service."
  }
}

variable "external_id" {
  description = "External id that Trailgrep must present when it assumes the role. Use the value shown for the storage account in Trailgrep, or generate one (openssl rand -hex 16) and enter the same value there."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9+=,.@:/_-]{16,128}$", var.external_id))
    error_message = "external_id must be 16 to 128 characters from the set AWS allows: letters, digits and + = , . @ : / _ -."
  }
}

variable "log_bucket_name" {
  description = "Name of the S3 bucket in this account that holds the logs."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.log_bucket_name))
    error_message = "log_bucket_name must be a bucket name, not an ARN or an s3:// URL."
  }
}

variable "log_bucket_prefix" {
  description = "Limit access to keys that start with this prefix, for example AWSLogs/. Empty means the whole bucket."
  type        = string
  default     = ""

  validation {
    condition     = !startswith(var.log_bucket_prefix, "/") && !can(regex("[*?]", var.log_bucket_prefix))
    error_message = "log_bucket_prefix must not start with / and must not contain * or ?."
  }
}

variable "kms_key_arns" {
  description = "ARNs of the KMS keys that encrypt the log objects. The role gets kms:Decrypt on them, through S3 only. Leave empty for SSE-S3 buckets."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for arn in var.kms_key_arns : can(regex("^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[0-9a-f-]+$", arn))])
    error_message = "Every entry of kms_key_arns must be a KMS key ARN, not an alias."
  }
}

variable "create_queue" {
  description = "Create a queue (and a dead-letter queue) in this account and region that receives the bucket's object-created notifications, and let the role read it."
  type        = bool
  default     = true
}

variable "manage_bucket_notification" {
  description = "Create the bucket's event notification to the queue. Terraform then owns the whole notification configuration of the bucket and removes notifications it does not know about, so leave false if the bucket already notifies another target."
  type        = bool
  default     = false
}

variable "tags" {
  description = "Tags added to every resource that supports them."
  type        = map(string)
  default     = {}
}
