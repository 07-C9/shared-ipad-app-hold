# ABOUTME: Terraform and provider versions for the Shared iPad app release resources, and the provider's region.
# ABOUTME: State is local until you add a backend; the commented block below shows an S3 backend to copy.
terraform {
  required_version = ">= 1.10"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.68"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.7"
    }
  }

  # Example remote state. Uncomment, fill in your own bucket, key and region, and run
  # `terraform init` again. use_lockfile needs Terraform 1.10 or later.
  #
  # backend "s3" {
  #   bucket       = "example-terraform-state"
  #   key          = "shared-ipad-app-hold/prod/terraform.tfstate"
  #   region       = "us-east-1"
  #   encrypt      = true
  #   use_lockfile = true
  # }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = local.tags
  }
}
