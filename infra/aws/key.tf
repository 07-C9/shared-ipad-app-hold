# ABOUTME: The app's customer-managed KMS key and its alias. The send history table (history.tf) is
# ABOUTME: encrypted with it; its policy holds only the account statement, and the release role reaches it through DynamoDB.

data "aws_partition" "this" {}

locals {
  key_name = "${local.app}-prod"

  # Written inline, not as an aws_iam_policy_document: Resource "*" in a key policy means this key
  # (AWS KMS developer guide, "Key policies").
  key_statements = [
    {
      Sid       = "AccountAdministersThroughIam"
      Effect    = "Allow"
      Principal = { AWS = "arn:${data.aws_partition.this.partition}:iam::${local.account_id}:root" }
      Action    = "kms:*"
      Resource  = "*"
    },
  ]
}

resource "aws_kms_key" "app" {
  description             = "${local.key_name}: encrypts the Shared iPad release job's send history table"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  policy                  = jsonencode({ Version = "2012-10-17", Statement = local.key_statements })

  # Deleting the key makes the table unreadable. Removing it on purpose means taking this line out first.
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_kms_alias" "app" {
  name          = "alias/${local.app}-prod"
  target_key_id = aws_kms_key.app.key_id
}
