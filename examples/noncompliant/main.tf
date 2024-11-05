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

