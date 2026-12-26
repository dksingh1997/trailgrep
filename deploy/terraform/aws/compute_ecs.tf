# Compute option "ecs": one Fargate task with two containers.
#
#   quickwit  the search engine, bound to 127.0.0.1 so only the other container reaches it
#   trailgrep    API, web app, ingest workers and detection scheduler (`trailgrep serve`)
#
# The task count is fixed at one. Trailgrep keeps its metadata in a SQLite file and the
# default Quickwit metastore is a file in S3; neither supports two writers. Deployments
# stop the old task before starting the new one for the same reason.

# Shared by both compute options.
resource "aws_security_group" "service" {
  count = local.create_compute ? 1 : 0

  name        = "${var.name}-service"
  description = "Trailgrep service: inbound API on port 8280 from the allowed ranges only"
  vpc_id      = var.vpc_id
  tags        = local.tags

  lifecycle {
    precondition {
      condition     = var.vpc_id != null && length(var.subnet_ids) > 0
      error_message = "vpc_id and subnet_ids are required when compute is ecs or ec2."
    }

    precondition {
      condition     = var.trailgrep_image != null && var.secret_key_secret_arn != null && var.admin_api_key_secret_arn != null
      error_message = "trailgrep_image, secret_key_secret_arn and admin_api_key_secret_arn are required when compute is ecs or ec2."
    }
  }
}

resource "aws_vpc_security_group_ingress_rule" "api" {
  for_each = local.create_compute ? toset(var.allowed_cidr_blocks) : toset([])

  security_group_id = aws_security_group.service[0].id
  description       = "Trailgrep API and web app"
  cidr_ipv4         = each.value
  ip_protocol       = "tcp"
  from_port         = local.api_port
  to_port           = local.api_port
}

# Outbound: S3, SQS, Secrets Manager, the image registry, vendor APIs that collectors
# poll and the alert sinks (Slack, PagerDuty, webhooks).
resource "aws_vpc_security_group_egress_rule" "all" {
  count = local.create_compute ? 1 : 0

  security_group_id = aws_security_group.service[0].id
  description       = "All outbound"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}

resource "aws_cloudwatch_log_group" "trailgrep" {
  count = local.create_ecs ? 1 : 0

  name              = "/trailgrep/${var.name}"
  retention_in_days = var.log_retention_days
  tags              = local.tags
}

resource "aws_ecs_cluster" "trailgrep" {
  count = local.create_ecs ? 1 : 0

  name = var.name
  tags = local.tags

  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

# ------------------------------------------------- durable disk for trailgrep.db

resource "aws_efs_file_system" "data" {
  count = local.create_ecs ? 1 : 0

  encrypted = true
  tags      = merge(local.tags, { Name = "${var.name}-data" })
}

resource "aws_security_group" "efs" {
  count = local.create_ecs ? 1 : 0

  name        = "${var.name}-efs"
  description = "Trailgrep data file system: NFS from the service only"
  vpc_id      = var.vpc_id
  tags        = local.tags
}

resource "aws_vpc_security_group_ingress_rule" "efs" {
  count = local.create_ecs ? 1 : 0

  security_group_id            = aws_security_group.efs[0].id
  description                  = "NFS from the Trailgrep task"
  referenced_security_group_id = aws_security_group.service[0].id
  ip_protocol                  = "tcp"
  from_port                    = 2049
  to_port                      = 2049
}

resource "aws_efs_mount_target" "data" {
  for_each = local.create_ecs ? toset(var.subnet_ids) : toset([])

  file_system_id  = aws_efs_file_system.data[0].id
  subnet_id       = each.value
  security_groups = [aws_security_group.efs[0].id]
}

resource "aws_efs_access_point" "trailgrep" {
  count = local.create_ecs ? 1 : 0

  file_system_id = aws_efs_file_system.data[0].id
  tags           = local.tags

  posix_user {
    uid = local.container_uid
    gid = local.container_uid
  }

  root_directory {
    path = "/trailgrep"

    creation_info {
      owner_uid   = local.container_uid
      owner_gid   = local.container_uid
      permissions = "0700"
    }
  }
}

# ---------------------------------------------------------------------- task

resource "aws_ecs_task_definition" "trailgrep" {
  count = local.create_ecs ? 1 : 0

  family                   = var.name
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = var.ecs_cpu
  memory                   = var.ecs_memory
  task_role_arn            = aws_iam_role.service.arn
  execution_role_arn       = aws_iam_role.ecs_execution[0].arn
  tags                     = local.tags

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = var.ecs_cpu_architecture
  }

  ephemeral_storage {
    size_in_gib = var.ecs_ephemeral_storage_gb
  }

  volume {
    name = "trailgrep-data"

    efs_volume_configuration {
      file_system_id     = aws_efs_file_system.data[0].id
      transit_encryption = "ENABLED"

      authorization_config {
        access_point_id = aws_efs_access_point.trailgrep[0].id
      }
    }
  }

  # Task scratch space: Quickwit's write-ahead log and caches.
  volume {
    name = "quickwit-data"
  }

  container_definitions = jsonencode([
    {
      name      = "quickwit"
      image     = var.quickwit_image
      essential = true
      command   = ["run"]

      environment = concat(
        [
          # Containers of one task share a network namespace, so the loopback address
          # keeps the engine, which has no authentication, private to the task.
          { name = "QW_LISTEN_ADDRESS", value = "127.0.0.1" },
          { name = "QW_DEFAULT_INDEX_ROOT_URI", value = local.index_root_uri },
          { name = "AWS_REGION", value = local.region },
        ],
        var.metastore_uri_secret_arn == null ? [{ name = "QW_METASTORE_URI", value = local.index_root_uri }] : [],
      )

      secrets = var.metastore_uri_secret_arn == null ? [] : [
        { name = "QW_METASTORE_URI", valueFrom = var.metastore_uri_secret_arn },
      ]

      mountPoints = [
        { sourceVolume = "quickwit-data", containerPath = local.quickwit_data_dir, readOnly = false },
      ]

      # The Quickwit image has no curl, so the check speaks HTTP through bash.
      healthCheck = {
        command = [
          "CMD", "bash", "-c",
          "exec 3<>/dev/tcp/127.0.0.1/${local.engine_port} && printf 'GET /health/livez HTTP/1.0\\r\\n\\r\\n' >&3 && grep -q ' 200 ' <&3",
        ]
        interval    = 10
        timeout     = 5
        retries     = 10
        startPeriod = 30
      }

      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = aws_cloudwatch_log_group.trailgrep[0].name
          "awslogs-region"        = local.region
          "awslogs-stream-prefix" = "quickwit"
        }
      }
    },
    {
      name      = "trailgrep"
      image     = var.trailgrep_image
      essential = true
      command   = ["serve"]

      dependsOn = [
        { containerName = "quickwit", condition = "HEALTHY" },
      ]

      portMappings = [
        { containerPort = local.api_port, protocol = "tcp" },
      ]

      environment = [
        { name = "TRAILGREP_DATA_DIR", value = local.trailgrep_data_dir },
        { name = "TRAILGREP_ENGINE", value = "quickwit" },
        { name = "TRAILGREP_ENGINE_URL", value = "http://127.0.0.1:${local.engine_port}" },
        { name = "TRAILGREP_LISTEN", value = "0.0.0.0:${local.api_port}" },
        { name = "TRAILGREP_OBJSTORE_URL", value = local.objstore_url },
        { name = "AWS_REGION", value = local.region },
      ]

      secrets = [
        { name = "TRAILGREP_SECRET_KEY", valueFrom = var.secret_key_secret_arn },
        { name = "TRAILGREP_ADMIN_API_KEY", valueFrom = var.admin_api_key_secret_arn },
      ]

      mountPoints = [
        { sourceVolume = "trailgrep-data", containerPath = local.trailgrep_data_dir, readOnly = false },
      ]

      healthCheck = {
        command     = ["CMD", "python", "/opt/trailgrep/healthcheck.py"]
        interval    = 15
        timeout     = 5
        retries     = 5
        startPeriod = 60
      }

      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = aws_cloudwatch_log_group.trailgrep[0].name
          "awslogs-region"        = local.region
          "awslogs-stream-prefix" = "trailgrep"
        }
      }
    },
  ])
}

resource "aws_ecs_service" "trailgrep" {
  count = local.create_ecs ? 1 : 0

  name             = var.name
  cluster          = aws_ecs_cluster.trailgrep[0].id
  task_definition  = aws_ecs_task_definition.trailgrep[0].arn
  launch_type      = "FARGATE"
  platform_version = "1.4.0"
  desired_count    = 1
  tags             = local.tags

  # Never two tasks at once: stop the old one, then start the new one. The server's
  # worker lease does not make a second task safe: two tasks are two hosts on one
  # network file system, where SQLite's locks and WAL mode do not hold.
  deployment_minimum_healthy_percent = 0
  deployment_maximum_percent         = 100

  network_configuration {
    subnets          = var.subnet_ids
    security_groups  = [aws_security_group.service[0].id]
    assign_public_ip = var.assign_public_ip
  }

  dynamic "load_balancer" {
    for_each = var.load_balancer_target_group_arn == null ? [] : [var.load_balancer_target_group_arn]

    content {
      target_group_arn = load_balancer.value
      container_name   = "trailgrep"
      container_port   = local.api_port
    }
  }

  depends_on = [
    aws_efs_mount_target.data,
    aws_iam_role_policy.ecs_execution,
    aws_iam_role_policy.service,
  ]
}
