# A small stack that passes every guardrail. The non-compliant twin lives in
# ../noncompliant and mostly uses the same resource names so the plans are easy to diff.

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "5.75.0"
    }
  }
}

locals {
  default_tags = {
    Owner       = "platform-team@example.com"
    Environment = "prod"
    CostCenter  = "cc-1234"
  }
}

provider "aws" {
  region = "eu-west-1"

  # Lets `make fixtures` plan without an AWS account. Drop these in real stacks.
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true

