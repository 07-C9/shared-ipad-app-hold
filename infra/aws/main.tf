# ABOUTME: Names and tags shared by every file in this root, and the Lambda code package.
# ABOUTME: Every resource name starts with local.app, so the IAM grants can stay narrow.
locals {
  app = "jamf-automations"
  tags = merge(
    {
      "application" = local.app
      "managed-by"  = "terraform"
    },
    var.extra_tags,
  )

  account_id = data.aws_caller_identity.this.account_id

  # The Shared iPad release job. Alarm files read these names.
  release_name           = "${local.app}-shared-ipad-release"
  release_log_group_name = "/aws/lambda/${local.release_name}"
}

data "aws_caller_identity" "this" {}

# Code only: no secrets in the package. boto3 comes from the Lambda runtime; the package has no
# other dependencies (tests/test_infra.py checks pyproject.toml). The archive provider zeroes every
# entry's timestamp, and output_file_mode fixes the permissions, so the same source gives the same
# zip on any machine.
data "archive_file" "code" {
  type             = "zip"
  source_dir       = "${path.module}/../../src"
  excludes         = ["**/__pycache__/**"]
  output_file_mode = "0644"
  output_path      = "${path.module}/.build/${local.app}.zip"
}
