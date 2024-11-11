# The same stack as ../compliant with the mistakes the guardrails exist to catch.
# Every rule in the catalog fires at least once on this plan.

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "5.75.0"
    }
  }
}

provider "aws" {
  region = "eu-west-1"

  # Lets `make fixtures` plan without an AWS account. Drop these in real stacks.
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true

  default_tags {
    tags = {
      Owner       = "platform-team@example.com"
      Environment = "prod"
      CostCenter  = "cc-1234"
    }
  }
}

# TAG_001: an aliased provider without default_tags, a classic oversight.
provider "aws" {
  alias  = "us_east_1"
  region = "us-east-1"

  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

variable "vpc_id" {
  type    = string
  default = "vpc-0a1b2c3d4e5f60000"
}

variable "subnet_ids" {
  type    = list(string)
  default = ["subnet-0a1b2c3d4e5f60001", "subnet-0a1b2c3d4e5f60002"]
}

# --- S3 -----------------------------------------------------------------------

# S3_003: no server-side encryption configuration.
resource "aws_s3_bucket" "assets" {
  bucket = "guardrails-example-assets"
}

# S3_001: public ACL.
resource "aws_s3_bucket_acl" "assets" {
  bucket = aws_s3_bucket.assets.id
  acl    = "public-read"
}

# S3_002: public access block with two flags switched off.
resource "aws_s3_bucket_public_access_block" "assets" {
  bucket = aws_s3_bucket.assets.id

  block_public_acls       = false
  block_public_policy     = true
  ignore_public_acls      = false
  restrict_public_buckets = true
}

# S3_002: no public access block at all.
resource "aws_s3_bucket" "exports" {
  bucket = "guardrails-example-exports"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "exports" {
  bucket = aws_s3_bucket.exports.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# --- IAM ----------------------------------------------------------------------

# IAM_001, IAM_002, IAM_003: an admin policy handed to a deploy pipeline.
resource "aws_iam_policy" "deployer" {
  name = "deployer"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "Everything"
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_iam_role" "ci" {
  name = "ci"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
    }]
  })
}

# IAM_003: PassRole on any role lets CI escalate to any role in the account.
# The IAM_002 waiver for this policy in examples/exceptions.json has expired.
resource "aws_iam_role_policy" "ci_deploy" {
  name = "deploy"
  role = aws_iam_role.ci.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["ecs:UpdateService", "iam:PassRole"]
      Resource = "*"
    }]
  })
}

# --- Network ------------------------------------------------------------------

# NET_001: SSH from anywhere.
resource "aws_security_group" "bastion" {
  name   = "bastion"
  vpc_id = var.vpc_id

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "web" {
  name   = "web"
  vpc_id = var.vpc_id
}

# NET_001: RDP from anywhere over IPv6.
resource "aws_vpc_security_group_ingress_rule" "web_rdp" {
  security_group_id = aws_security_group.web.id
  cidr_ipv6         = "::/0"
  from_port         = 3389
  to_port           = 3389
  ip_protocol       = "tcp"
}

# NET_002: every port and protocol from anywhere.
resource "aws_security_group_rule" "web_all" {
  type              = "ingress"
  security_group_id = aws_security_group.web.id
  from_port         = 0
  to_port           = 0
  protocol          = "-1"
  cidr_blocks       = ["0.0.0.0/0"]
}

# --- RDS ----------------------------------------------------------------------

# RDS_001, RDS_002, RDS_003 (Environment=prod comes from default_tags).
resource "aws_db_instance" "orders" {
  identifier                  = "orders"
  engine                      = "postgres"
  engine_version              = "16.4"
  instance_class              = "db.t4g.medium"
  allocated_storage           = 20
  username                    = "orders"
  manage_master_user_password = true
  storage_encrypted           = false
  publicly_accessible         = true
  skip_final_snapshot         = true
}

# --- EBS / EKS ----------------------------------------------------------------

# EBS_001
resource "aws_ebs_volume" "data" {
  availability_zone = "eu-west-1a"
  size              = 50
  encrypted         = false
}

resource "aws_iam_role" "eks" {
  name = "eks-cluster"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "eks.amazonaws.com" }
    }]
  })
}

# EKS_001: public endpoint, public_access_cidrs left at the 0.0.0.0/0 default.
resource "aws_eks_cluster" "main" {
  name     = "main"
  role_arn = aws_iam_role.eks.arn

  vpc_config {
    subnet_ids             = var.subnet_ids
    endpoint_public_access = true
  }
}

# --- Tagging ------------------------------------------------------------------

# TAG_001: only Owner, via the untagged provider alias.
resource "aws_sns_topic" "alerts" {
  provider = aws.us_east_1
  name     = "billing-alerts"
  tags = {
    Owner = "platform-team@example.com"
  }
}
