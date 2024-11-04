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

