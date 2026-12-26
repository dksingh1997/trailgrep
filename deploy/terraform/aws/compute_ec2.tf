# Compute option "ec2": one instance that runs both containers with Docker, started by
# systemd. Everything on the instance is set up by templates/user-data.sh.tftpl.
#
# State lives on a separate encrypted EBS volume mounted at /var/lib/trailgrep, so replacing
# the instance (a new AMI, a changed user-data script) keeps the metadata database.

data "aws_ssm_parameter" "ami" {
  count = local.create_ec2 ? 1 : 0

  name = var.ec2_ami_ssm_parameter
}

data "aws_subnet" "ec2" {
  count = local.create_ec2 ? 1 : 0

  id = var.subnet_ids[0]
}

resource "aws_iam_instance_profile" "service" {
  count = local.create_instance_profile ? 1 : 0

  name = "${var.name}-service"
  role = aws_iam_role.service.name
  tags = local.tags
}

resource "aws_ebs_volume" "data" {
  count = local.create_ec2 ? 1 : 0

  availability_zone = data.aws_subnet.ec2[0].availability_zone
  size              = var.ec2_data_volume_gb
  type              = "gp3"
  encrypted         = true
  tags              = merge(local.tags, { Name = "${var.name}-data" })
}

resource "aws_instance" "trailgrep" {
  count = local.create_ec2 ? 1 : 0

  ami                         = nonsensitive(data.aws_ssm_parameter.ami[0].value)
  instance_type               = var.ec2_instance_type
  subnet_id                   = var.subnet_ids[0]
  vpc_security_group_ids      = [aws_security_group.service[0].id]
  iam_instance_profile        = aws_iam_instance_profile.service[0].name
  associate_public_ip_address = var.assign_public_ip
  user_data_replace_on_change = true
  tags                        = merge(local.tags, { Name = var.name })

  user_data = templatefile("${path.module}/templates/user-data.sh.tftpl", {
    region                   = local.region
    data_volume_id           = aws_ebs_volume.data[0].id
    trailgrep_image             = var.trailgrep_image
    quickwit_image           = var.quickwit_image
    index_root_uri           = local.index_root_uri
    objstore_url             = local.objstore_url
    api_port                 = local.api_port
    engine_port              = local.engine_port
    container_uid            = local.container_uid
    secret_key_secret_arn    = var.secret_key_secret_arn
    admin_api_key_secret_arn = var.admin_api_key_secret_arn
    metastore_uri_secret_arn = var.metastore_uri_secret_arn == null ? "" : var.metastore_uri_secret_arn
    ecr_registries           = distinct([for arn in var.ecr_repository_arns : "${split(":", arn)[4]}.dkr.ecr.${split(":", arn)[3]}.amazonaws.com"])
  })

  # Instance metadata v2 only, and no hop to containers that do not use host networking.
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type = "gp3"
    volume_size = 30
    encrypted   = true
  }

  depends_on = [
    aws_iam_role_policy.service,
    aws_iam_role_policy.ec2_startup,
  ]
}

resource "aws_volume_attachment" "data" {
  count = local.create_ec2 ? 1 : 0

  device_name                    = "/dev/sdf"
  volume_id                      = aws_ebs_volume.data[0].id
  instance_id                    = aws_instance.trailgrep[0].id
  stop_instance_before_detaching = true
}
