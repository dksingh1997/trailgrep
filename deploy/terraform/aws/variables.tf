# ------------------------------------------------------------------- general

variable "name" {
  description = "Prefix for the names of every resource this module creates."
  type        = string
  default     = "trailgrep"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,22}[a-z0-9]$", var.name))
    error_message = "name must be 3 to 24 characters: lowercase letters, digits and hyphens, starting with a letter."
  }
}

variable "tags" {
  description = "Tags added to every resource that supports them."
  type        = map(string)
  default     = {}
}

# -------------------------------------------------------------- index bucket

variable "index_bucket_name" {
  description = "Name of the S3 bucket for the search index and collect buffers. Leave null to use <name>-index-<account id>-<region>."
  type        = string
  default     = null

  validation {
    condition     = var.index_bucket_name == null || can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.index_bucket_name))
    error_message = "index_bucket_name must be a valid S3 bucket name: 3 to 63 lowercase letters, digits, dots and hyphens."
  }
}

variable "index_bucket_kms_key_arn" {
  description = "ARN of a customer managed KMS key that encrypts the index bucket. Leave null to use S3 managed keys (SSE-S3)."
  type        = string
  default     = null

  validation {
    condition     = var.index_bucket_kms_key_arn == null || can(regex("^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[0-9a-f-]+$", var.index_bucket_kms_key_arn))
    error_message = "index_bucket_kms_key_arn must be a KMS key ARN such as arn:aws:kms:us-east-1:111122223333:key/<key id>."
  }
}

variable "index_bucket_force_destroy" {
  description = "Allow terraform destroy to delete the index bucket even when it holds data. Keep false in production."
  type        = bool
  default     = false
}

variable "incomplete_upload_days" {
  description = "Days after which an unfinished multipart upload in the index bucket is aborted and its parts are deleted."
  type        = number
  default     = 7

  validation {
    condition     = var.incomplete_upload_days >= 1 && var.incomplete_upload_days <= 30 && floor(var.incomplete_upload_days) == var.incomplete_upload_days
    error_message = "incomplete_upload_days must be a whole number from 1 to 30."
  }
}

# --------------------------------------------------------------- log sources

variable "log_bucket_names" {
  description = "Names of the S3 buckets in this account that hold logs. The service role gets read-only access to them. For buckets in other accounts, apply the aws-log-source module there and list its role in log_source_role_arns."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for bucket in var.log_bucket_names : can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", bucket))])
    error_message = "Every entry of log_bucket_names must be a bucket name, not an ARN or an s3:// URL."
  }
}

variable "log_bucket_kms_key_arns" {
  description = "ARNs of the KMS keys that encrypt objects in the log buckets. The service role gets kms:Decrypt on these keys, through S3 only. Leave empty for SSE-S3 buckets."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for arn in var.log_bucket_kms_key_arns : can(regex("^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[0-9a-f-]+$", arn))])
    error_message = "Every entry of log_bucket_kms_key_arns must be a KMS key ARN, not an alias."
  }
}

variable "log_source_role_arns" {
  description = "ARNs of the roles created by the aws-log-source module (or trailgrep-log-access.yaml) in other accounts. The service role may assume exactly these roles."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for arn in var.log_source_role_arns : can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/.+$", arn))])
    error_message = "Every entry of log_source_role_arns must be an IAM role ARN."
  }
}

variable "manage_bucket_notifications" {
  description = "Create the S3 event notification on each bucket in log_bucket_names. Terraform then owns the whole notification configuration of those buckets and removes notifications it does not know about, so leave false for buckets that already notify another target."
  type        = bool
  default     = false
}

variable "notification_filter_prefix" {
  description = "Only objects whose key starts with this prefix are announced, for example AWSLogs/. Empty means every object."
  type        = string
  default     = ""

  validation {
    condition     = !startswith(var.notification_filter_prefix, "/") && !can(regex("[*?]", var.notification_filter_prefix))
    error_message = "notification_filter_prefix must not start with / and must not contain * or ?."
  }
}

# --------------------------------------------------------------------- queue

variable "queue_visibility_timeout_seconds" {
  description = "How long a received message stays hidden from other readers. Must be longer than the time it takes to ingest one log file."
  type        = number
  default     = 300

  validation {
    condition     = var.queue_visibility_timeout_seconds >= 30 && var.queue_visibility_timeout_seconds <= 43200
    error_message = "queue_visibility_timeout_seconds must be between 30 and 43200."
  }
}

variable "queue_message_retention_seconds" {
  description = "How long an unread message stays in the queue. This is how long the service may be down without missing new objects."
  type        = number
  default     = 345600

  validation {
    condition     = var.queue_message_retention_seconds >= 3600 && var.queue_message_retention_seconds <= 1209600
    error_message = "queue_message_retention_seconds must be between 3600 (1 hour) and 1209600 (14 days)."
  }
}

variable "dlq_max_receive_count" {
  description = "Number of failed attempts after which a message moves to the dead-letter queue."
  type        = number
  default     = 5

  validation {
    condition     = var.dlq_max_receive_count >= 1 && var.dlq_max_receive_count <= 1000
    error_message = "dlq_max_receive_count must be between 1 and 1000."
  }
}

# ------------------------------------------------------------------- compute

variable "compute" {
  description = "Where the service runs: ecs (one Fargate task with two containers), ec2 (one instance set up by a user-data script) or none (storage, queue and role only, for Kubernetes or your own host)."
  type        = string
  default     = "none"

  validation {
    condition     = contains(["ecs", "ec2", "none"], var.compute)
    error_message = "compute must be ecs, ec2 or none."
  }
}

variable "vpc_id" {
  description = "VPC for the service. Required when compute is ecs or ec2."
  type        = string
  default     = null

  validation {
    condition     = var.vpc_id == null || can(regex("^vpc-[0-9a-f]+$", var.vpc_id))
    error_message = "vpc_id must look like vpc-0123456789abcdef0."
  }
}

variable "subnet_ids" {
  description = "Subnets for the service. Required when compute is ecs or ec2. The ec2 option uses the first one. The subnets need a route to S3, SQS and the image registry (NAT gateway or VPC endpoints)."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for subnet in var.subnet_ids : can(regex("^subnet-[0-9a-f]+$", subnet))])
    error_message = "Every entry of subnet_ids must look like subnet-0123456789abcdef0."
  }
}

variable "allowed_cidr_blocks" {
  description = "IPv4 ranges that may reach the API and web app on port 8280. Empty means no inbound access. The port is plain HTTP, so open it only to a load balancer or a private network."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for cidr in var.allowed_cidr_blocks : can(cidrhost(cidr, 0)) && cidr != "0.0.0.0/0"])
    error_message = "allowed_cidr_blocks must hold valid IPv4 CIDR ranges and must not contain 0.0.0.0/0. Put a load balancer with TLS in front instead."
  }
}

variable "assign_public_ip" {
  description = "Give the task or instance a public IP address. Needed only in a public subnet without a NAT gateway."
  type        = bool
  default     = false
}

variable "trailgrep_image" {
  description = "Container image of the Trailgrep server, with a tag or digest, for example 111122223333.dkr.ecr.us-east-1.amazonaws.com/trailgrep:0.1.0. Required when compute is ecs or ec2. Build it from deploy/docker/Dockerfile."
  type        = string
  default     = null

  validation {
    condition     = var.trailgrep_image == null || can(regex("^[^\\s:@]+(:[0-9]+)?(/[^\\s:@]+)*(:[A-Za-z0-9_][A-Za-z0-9_.-]*|@sha256:[0-9a-f]{64})$", var.trailgrep_image)) && !endswith(coalesce(var.trailgrep_image, "x"), ":latest")
    error_message = "trailgrep_image must include a tag or a digest, and the tag must not be latest."
  }
}

variable "quickwit_image" {
  description = "Container image of the Quickwit engine. Trailgrep is tested with 0.9.3."
  type        = string
  default     = "quickwit/quickwit:0.9.3"

  validation {
    condition     = can(regex("(:[A-Za-z0-9_][A-Za-z0-9_.-]*|@sha256:[0-9a-f]{64})$", var.quickwit_image)) && !endswith(var.quickwit_image, ":latest")
    error_message = "quickwit_image must include a tag or a digest, and the tag must not be latest."
  }
}

variable "ecr_repository_arns" {
  description = "ARNs of the private ECR repositories that hold the images. Grants pull access to the task or instance. Leave empty for public images."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for arn in var.ecr_repository_arns : can(regex("^arn:aws[a-z-]*:ecr:[a-z0-9-]+:[0-9]{12}:repository/.+$", arn))])
    error_message = "Every entry of ecr_repository_arns must be an ECR repository ARN."
  }
}

variable "secret_key_secret_arn" {
  description = "ARN of the Secrets Manager secret whose plain-text value becomes TRAILGREP_SECRET_KEY (encrypts sink secrets). Required when compute is ecs or ec2."
  type        = string
  default     = null

  validation {
    condition     = var.secret_key_secret_arn == null || can(regex("^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:.+$", var.secret_key_secret_arn))
    error_message = "secret_key_secret_arn must be a Secrets Manager secret ARN."
  }
}

variable "admin_api_key_secret_arn" {
  description = "ARN of the Secrets Manager secret whose plain-text value becomes TRAILGREP_ADMIN_API_KEY (bootstraps the first API key). Required when compute is ecs or ec2."
  type        = string
  default     = null

  validation {
    condition     = var.admin_api_key_secret_arn == null || can(regex("^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:.+$", var.admin_api_key_secret_arn))
    error_message = "admin_api_key_secret_arn must be a Secrets Manager secret ARN."
  }
}

variable "metastore_uri_secret_arn" {
  description = "ARN of a Secrets Manager secret that holds a postgres:// URI for the Quickwit metastore. Leave null to keep a file-backed metastore in the index bucket, which supports exactly one Quickwit node."
  type        = string
  default     = null

  validation {
    condition     = var.metastore_uri_secret_arn == null || can(regex("^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:.+$", var.metastore_uri_secret_arn))
    error_message = "metastore_uri_secret_arn must be a Secrets Manager secret ARN."
  }
}

variable "log_retention_days" {
  description = "Days to keep the service's own output in CloudWatch Logs (ecs only)."
  type        = number
  default     = 30

  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731], var.log_retention_days)
    error_message = "log_retention_days must be a retention period that CloudWatch Logs accepts, such as 7, 30, 90 or 365."
  }
}

# ----------------------------------------------------------------------- ecs

variable "ecs_cpu" {
  description = "CPU units for the Fargate task (1024 is one vCPU), shared by both containers. See docs/site/getting-started/sizing.md."
  type        = number
  default     = 4096

  validation {
    condition     = contains([2048, 4096, 8192, 16384], var.ecs_cpu)
    error_message = "ecs_cpu must be 2048, 4096, 8192 or 16384."
  }
}

variable "ecs_memory" {
  description = "Memory in MiB for the Fargate task, shared by both containers. Must be a size Fargate offers for the chosen CPU."
  type        = number
  default     = 16384

  validation {
    condition     = var.ecs_memory >= 8192 && var.ecs_memory <= 122880 && var.ecs_memory % 1024 == 0
    error_message = "ecs_memory must be a multiple of 1024 between 8192 and 122880."
  }
}

variable "ecs_cpu_architecture" {
  description = "CPU architecture of the Fargate task. Both images must be built for it."
  type        = string
  default     = "ARM64"

  validation {
    condition     = contains(["ARM64", "X86_64"], var.ecs_cpu_architecture)
    error_message = "ecs_cpu_architecture must be ARM64 or X86_64."
  }
}

variable "ecs_ephemeral_storage_gb" {
  description = "Scratch disk of the Fargate task in GiB. Quickwit keeps its write-ahead log and split cache here; the contents are lost when the task is replaced."
  type        = number
  default     = 100

  validation {
    condition     = var.ecs_ephemeral_storage_gb >= 21 && var.ecs_ephemeral_storage_gb <= 200
    error_message = "ecs_ephemeral_storage_gb must be between 21 and 200."
  }
}

variable "load_balancer_target_group_arn" {
  description = "ARN of a load balancer target group (target type ip, port 8280, health check path /healthz) to register the Fargate task with. Leave null for no load balancer."
  type        = string
  default     = null

  validation {
    condition     = var.load_balancer_target_group_arn == null || can(regex("^arn:aws[a-z-]*:elasticloadbalancing:[a-z0-9-]+:[0-9]{12}:targetgroup/.+$", var.load_balancer_target_group_arn))
    error_message = "load_balancer_target_group_arn must be a target group ARN."
  }
}

# ----------------------------------------------------------------------- ec2

variable "ec2_instance_type" {
  description = "Instance type for the ec2 option. Must match the architecture of ec2_ami_ssm_parameter and of both images."
  type        = string
  default     = "m7g.xlarge"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]*\\.[a-z0-9]+$", var.ec2_instance_type))
    error_message = "ec2_instance_type must look like m7g.xlarge."
  }
}

variable "ec2_ami_ssm_parameter" {
  description = "Public SSM parameter that resolves to the AMI. The user-data script expects Amazon Linux 2023."
  type        = string
  default     = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"

  validation {
    condition     = startswith(var.ec2_ami_ssm_parameter, "/aws/service/ami-amazon-linux-latest/al2023-")
    error_message = "ec2_ami_ssm_parameter must name an Amazon Linux 2023 AMI parameter under /aws/service/ami-amazon-linux-latest/."
  }
}

variable "ec2_data_volume_gb" {
  description = "Size in GiB of the encrypted EBS volume mounted at /var/lib/trailgrep. It holds the metadata database and Quickwit's local state, and it outlives the instance."
  type        = number
  default     = 200

  validation {
    condition     = var.ec2_data_volume_gb >= 20 && var.ec2_data_volume_gb <= 16384
    error_message = "ec2_data_volume_gb must be between 20 and 16384."
  }
}

# ----------------------------------------------------------------------- eks

variable "eks_oidc_provider_arn" {
  description = "ARN of the IAM OIDC provider of an EKS cluster. When set, the Kubernetes service account in eks_service_account may assume the service role (IRSA). Use with compute = none and the Helm chart."
  type        = string
  default     = null

  validation {
    condition     = var.eks_oidc_provider_arn == null || can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:oidc-provider/.+$", var.eks_oidc_provider_arn))
    error_message = "eks_oidc_provider_arn must be an IAM OIDC provider ARN."
  }
}

variable "eks_service_account" {
  description = "Kubernetes service account allowed to assume the service role, written as namespace/name."
  type        = string
  default     = "trailgrep/trailgrep"

  validation {
    condition     = can(regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?/[a-z0-9]([a-z0-9.-]*[a-z0-9])?$", var.eks_service_account))
    error_message = "eks_service_account must be written as namespace/name."
  }
}
