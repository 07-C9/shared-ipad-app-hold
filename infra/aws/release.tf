# ABOUTME: The Shared iPad app release function, its role and log group, and the EventBridge Scheduler schedule
# ABOUTME: that runs it every 5 minutes, with the scheduler's role, schedule group and dead-letter queue.

resource "aws_cloudwatch_log_group" "release" {
  #checkov:skip=CKV_AWS_338:90 days by default (log_retention_days).
  #checkov:skip=CKV_AWS_158:Holds Jamf mobile device IDs, enrollment times and run counts, plus the serial number and asset tag on the overdue, released_early and needs_person lines only; never device names or the client secret, so the AWS-owned key is enough.
  name              = local.release_log_group_name
  retention_in_days = var.log_retention_days
}

data "aws_iam_policy_document" "lambda_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "release" {
  name                 = local.release_name
  description          = "Runs the Shared iPad app release job: reads its Jamf client secret, reads and writes its send history table on the app key, publishes needs-a-person messages to its alerts topic, and writes its own log group."
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = var.permissions_boundary_arn
}

# One statement per AWS call the function makes, on this job's resources only.
data "aws_iam_policy_document" "release" {
  statement {
    sid       = "OwnLog"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.release.arn}:*"]
  }

  statement {
    sid       = "JamfClientSecret"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.release_jamf.arn]
  }

  # history.py: BatchGetItem to read the held iPads' rows, PutItem to write one after each release write.
  statement {
    sid       = "SendHistory"
    actions   = ["dynamodb:BatchGetItem", "dynamodb:PutItem"]
    resources = [aws_dynamodb_table.history.arn]
  }

  # notify.py: one message per held iPad that needs a person, to the alerts topic the forwarder reads.
  statement {
    sid       = "NeedsPersonMessages"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }

  # DynamoDB uses the table's key on the caller's behalf (AWS DynamoDB "Key policy for a customer managed key":
  # kms:ViaService dynamodb.*.amazonaws.com).
  statement {
    sid       = "AppKeyThroughDynamoDB"
    actions   = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey"]
    resources = [aws_kms_key.app.arn]
    condition {
      test     = "StringLike"
      variable = "kms:ViaService"
      values   = ["dynamodb.*.amazonaws.com"]
    }
  }
}

resource "aws_iam_role_policy" "release" {
  name   = "shared-ipad-release"
  role   = aws_iam_role.release.id
  policy = data.aws_iam_policy_document.release.json
}

resource "aws_lambda_function" "release" {
  #checkov:skip=CKV_AWS_50:Short runs every 5 minutes; the log and the run alarms cover it, and X-Ray adds cost with no reader.
  #checkov:skip=CKV_AWS_272:No Lambda code-signing profile is configured.
  #checkov:skip=CKV_AWS_173:The environment holds the Jamf URL, a secret ARN (not its value), a group ID, the attribute name, numbers and the write switch; no secret, so the AWS-owned key is enough.
  #checkov:skip=CKV_AWS_117:Calls only Jamf Pro and AWS public endpoints; a VPC adds a NAT gateway for nothing.
  #checkov:skip=CKV_AWS_116:Async retries are 0 (event invoke config below) and the next 5-minute run reads the hold group again; the run alarms report a failed run.
  function_name = local.release_name
  description   = "Every 5 minutes, sets the Jamf extension attribute ${var.release_ea_name} to Released on held Shared iPads that enrolled ${var.release_after_minutes}+ minutes ago and whose setup Jamf shows finished, so Jamf sends their apps."
  role          = aws_iam_role.release.arn
  handler       = "jamf_automations.shared_ipad_release.handler.handler"
  runtime       = "python3.13"
  architectures = ["arm64"]
  timeout       = 180
  # Lambda gives CPU in proportion to memory (docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html:
  # one vCPU at 1,769 MB), so 128 MB is about 7 percent of a vCPU. Runs at 128 MB came close to the
  # memory limit and could run out of time, so 512 MB leaves headroom over observed peaks.
  # The 5-minute runs average about 4 s: 512 MB costs about 17,000 GB-s a month, under the 400,000 GB-s a
  # month free tier (aws.amazon.com/lambda/pricing), and at most about 30 cents at the list price.
  memory_size      = 512
  filename         = data.archive_file.code.output_path
  source_code_hash = data.archive_file.code.output_base64sha256

  # Runs never overlap: two runs at once could each send a full per-run limit and release twice as many.
  reserved_concurrent_executions = 1

  environment {
    variables = {
      JAMF_URL              = var.jamf_url
      JAMF_SECRET_ARN       = aws_secretsmanager_secret.release_jamf.arn
      HOLD_GROUP_ID         = var.hold_group_id
      EA_NAME               = var.release_ea_name
      EA_ID                 = var.release_ea_id
      RELEASE_AFTER_MINUTES = tostring(var.release_after_minutes)
      OVERDUE_AFTER_MINUTES = tostring(var.overdue_after_minutes)
      WRITES_ENABLED        = var.writes_enabled ? "true" : "false"
      MAX_RELEASES_PER_RUN  = tostring(var.max_releases_per_run)
      HISTORY_TABLE         = aws_dynamodb_table.history.name
      ALERT_TOPIC_ARN       = aws_sns_topic.alerts.arn
    }
  }

  depends_on = [aws_cloudwatch_log_group.release, aws_iam_role_policy.release]
}

# No retries of a failed run: the next run reads the hold group again. An event age under the 5-minute interval, so
# an invocation throttled behind a running one (reserved concurrency 1) is dropped, not queued for up to six hours
# (the async default) and run back to back with the next schedule.
resource "aws_lambda_function_event_invoke_config" "release" {
  function_name                = aws_lambda_function.release.function_name
  maximum_retry_attempts       = 0
  maximum_event_age_in_seconds = 240
}

# --- EventBridge Scheduler ---

# Schedules sit in the app's own group.
resource "aws_scheduler_schedule_group" "this" {
  name = "${local.app}-schedules"
}

data "aws_iam_policy_document" "scheduler_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["scheduler.amazonaws.com"]
    }
    # Only this account's schedules may use the role (confused-deputy guard).
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "scheduler" {
  name                 = "${local.release_name}-scheduler"
  description          = "Lets EventBridge Scheduler invoke ${local.release_name} on its 5-minute schedule and dead-letter an invocation it could not deliver."
  assume_role_policy   = data.aws_iam_policy_document.scheduler_trust.json
  permissions_boundary = var.permissions_boundary_arn
}

data "aws_iam_policy_document" "scheduler" {
  statement {
    sid       = "InvokeRelease"
    actions   = ["lambda:InvokeFunction"]
    resources = [aws_lambda_function.release.arn]
  }
  statement {
    sid       = "DeadLetter"
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.schedule_dlq.arn]
  }
}

resource "aws_iam_role_policy" "scheduler" {
  name   = "invoke-shared-ipad-release"
  role   = aws_iam_role.scheduler.id
  policy = data.aws_iam_policy_document.scheduler.json
}

resource "aws_sqs_queue" "schedule_dlq" {
  name                      = "${local.release_name}-schedule-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

resource "aws_scheduler_schedule" "release" {
  #checkov:skip=CKV_AWS_297:The input is an empty object; a customer-managed key would protect nothing.
  name        = local.release_name
  group_name  = aws_scheduler_schedule_group.this.name
  description = "Every 5 minutes: release held Shared iPads that enrolled at least ${var.release_after_minutes} minutes ago and whose setup Jamf shows finished (sets the Jamf extension attribute ${var.release_ea_name})."
  state       = var.schedules_enabled ? "ENABLED" : "DISABLED"

  schedule_expression          = "rate(5 minutes)"
  schedule_expression_timezone = var.alert_time_zone

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_lambda_function.release.arn
    role_arn = aws_iam_role.scheduler.arn
    input    = jsonencode({})

    # A missed run is covered by the next one 5 minutes later, so no redelivery.
    retry_policy {
      maximum_retry_attempts       = 0
      maximum_event_age_in_seconds = 60
    }

    dead_letter_config {
      arn = aws_sqs_queue.schedule_dlq.arn
    }
  }
}
