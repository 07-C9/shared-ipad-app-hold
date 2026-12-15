# ABOUTME: Alert path: alarm topic -> forwarder function -> SES email to the alert recipient, with a dead-letter queue,
# ABOUTME: a health notifier watching the forwarder, and the SES configuration set and its delivery-event topic.
# Never an SNS email subscription for alerts (a mail link scanner can unsubscribe it); a health notifier watches
# the forwarder. Uses local.app, local.account_id and data.archive_file.code (main.tf), var.aws_region and
# var.permissions_boundary_arn (variables.tf), and data.aws_iam_policy_document.lambda_trust and aws_cloudwatch_log_group.release (release.tf).

locals {
  alert_sender    = var.alert_sender
  alert_recipient = var.alert_recipient
  # Delivery problems go to a different mailbox, so a broken alerts mailbox cannot swallow its own notices.
  ses_events_recipient = var.ses_events_recipient
  # The verified SES identity is created outside this root; this root only names it in IAM.
  ses_identity_arn  = "arn:${data.aws_partition.this.partition}:ses:${var.aws_region}:${local.account_id}:identity/${var.ses_identity}"
  forwarder_handler = "jamf_automations.alerting.forwarder.lambda_handler"
}

# --- SES configuration set ---

resource "aws_sesv2_configuration_set" "alerts" {
  configuration_set_name = "${local.app}-prod"

  delivery_options {
    tls_policy = "REQUIRE"
  }

  reputation_options {
    reputation_metrics_enabled = true
  }

  sending_options {
    sending_enabled = true
  }

  suppression_options {
    suppressed_reasons = ["BOUNCE", "COMPLAINT"]
  }
}

resource "aws_sns_topic" "ses_events" {
  #checkov:skip=CKV_AWS_26:Carries SES delivery events for alert mail (no secret, no student data); a customer key would need key policy for SES.
  name = "${local.app}-ses-events"
}

resource "aws_sns_topic_policy" "ses_events" {
  arn = aws_sns_topic.ses_events.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AlertConfigurationSetPublishes"
      Effect    = "Allow"
      Principal = { Service = "ses.amazonaws.com" }
      Action    = "sns:Publish"
      Resource  = aws_sns_topic.ses_events.arn
      Condition = {
        StringEquals = {
          "AWS:SourceAccount" = local.account_id
          "AWS:SourceArn"     = aws_sesv2_configuration_set.alerts.arn
        }
      }
    }]
  })
}

# Confirmed with authenticated unsubscribe (README, Setup, AWS and Terraform step 4), so one forwarded notice cannot unsubscribe the address.
resource "aws_sns_topic_subscription" "ses_events_to_recipient" {
  topic_arn = aws_sns_topic.ses_events.arn
  protocol  = "email"
  endpoint  = local.ses_events_recipient
}

resource "aws_sesv2_configuration_set_event_destination" "sns" {
  configuration_set_name = aws_sesv2_configuration_set.alerts.configuration_set_name
  event_destination_name = "bounces-complaints-rejects-to-sns"

  event_destination {
    enabled              = true
    matching_event_types = ["BOUNCE", "COMPLAINT", "REJECT"]

    sns_destination {
      topic_arn = aws_sns_topic.ses_events.arn
    }
  }

  depends_on = [aws_sns_topic_policy.ses_events]
}

# The identity and the app's own set only, From pinned, the alerts mailbox the only recipient; never
# Resource "*".
data "aws_iam_policy_document" "send_alerts" {
  statement {
    sid       = "SendAlertsFromTheAppSet"
    actions   = ["ses:SendEmail"]
    resources = [local.ses_identity_arn, aws_sesv2_configuration_set.alerts.arn]
    condition {
      test     = "StringEquals"
      variable = "ses:FromAddress"
      values   = [local.alert_sender]
    }
    condition {
      test     = "ForAllValues:StringEquals"
      variable = "ses:Recipients"
      values   = [local.alert_recipient]
    }
  }
}

# --- Alarm topic and forwarder ---

resource "aws_sns_topic" "alerts" {
  #checkov:skip=CKV_AWS_26:CloudWatch alarms can't publish to a topic encrypted with the AWS-managed SNS key; alarm text and the release job's per-iPad messages (Jamf id, serial, asset tag, status, times) hold no secret.
  name = "${local.app}-alerts"
}

resource "aws_cloudwatch_log_group" "forwarder" {
  #checkov:skip=CKV_AWS_338:90 days by default (alerting_log_retention_days).
  #checkov:skip=CKV_AWS_158:Holds alarm names and subjects only; the AWS-owned key is enough.
  name              = "/aws/lambda/${local.app}-alarm-forwarder"
  retention_in_days = var.alerting_log_retention_days
}

resource "aws_sqs_queue" "forwarder_dlq" {
  name                      = "${local.app}-alarm-forwarder-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

resource "aws_iam_role" "forwarder" {
  name                 = "${local.app}-alarm-forwarder"
  description          = "Lets the ${local.app} alarm forwarder write its own log, read the overdue lines in the Shared iPad release log, email alarms by SES from ${local.alert_sender} to the alert recipient only, and dead-letter an alarm it could not send."
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = var.permissions_boundary_arn
}

data "aws_iam_policy_document" "forwarder" {
  source_policy_documents = [data.aws_iam_policy_document.send_alerts.json]
  statement {
    sid       = "OwnLog"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.forwarder.arn}:*"]
  }
  statement {
    sid       = "DeadLetter"
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.forwarder_dlq.arn]
  }
  # The overdue email lists each held iPad from the release job's overdue log lines. Read only, that one log group:
  # its ARN and the same ARN with ":*" (its streams), so the grant matches either form the call is authorized against.
  statement {
    sid       = "ReadReleaseLog"
    actions   = ["logs:FilterLogEvents"]
    resources = [aws_cloudwatch_log_group.release.arn, "${aws_cloudwatch_log_group.release.arn}:*"]
  }
}

resource "aws_iam_role_policy" "forwarder" {
  name   = "forward-alarms"
  role   = aws_iam_role.forwarder.id
  policy = data.aws_iam_policy_document.forwarder.json
}

resource "aws_lambda_function" "forwarder" {
  #checkov:skip=CKV_AWS_50:Invoked only by alarms; its log and the health alarms cover it.
  #checkov:skip=CKV_AWS_272:No Lambda code-signing profile is configured.
  #checkov:skip=CKV_AWS_173:The environment holds addresses, names, log groups and a number; no secret.
  #checkov:skip=CKV_AWS_117:Calls only the SES and CloudWatch Logs public endpoints; a VPC adds a NAT gateway for nothing.
  #checkov:skip=CKV_AWS_115:Concurrency is bounded by alarm volume; reserving it would take account capacity for no gain.
  function_name    = "${local.app}-alarm-forwarder"
  description      = "Emails ${aws_sns_topic.alerts.name} alarms to ${local.alert_recipient} by SES in plain language (what happened, what it means, what to do)."
  role             = aws_iam_role.forwarder.arn
  handler          = local.forwarder_handler
  runtime          = "python3.13"
  architectures    = ["arm64"]
  timeout          = 30
  memory_size      = 128
  filename         = data.archive_file.code.output_path
  source_code_hash = data.archive_file.code.output_base64sha256

  dead_letter_config {
    target_arn = aws_sqs_queue.forwarder_dlq.arn
  }

  environment {
    variables = {
      PROJECT               = local.app
      ALERT_SENDER          = local.alert_sender
      ALERT_RECIPIENT       = local.alert_recipient
      CONFIGURATION_SET     = aws_sesv2_configuration_set.alerts.configuration_set_name
      LOG_GROUP             = aws_cloudwatch_log_group.release.name
      RELEASE_LOG_GROUP     = aws_cloudwatch_log_group.release.name
      OVERDUE_AFTER_MINUTES = tostring(var.overdue_after_minutes)
      JAMF_URL              = var.jamf_url
      REPO_URL              = var.repo_url
      ASSET_TAG_LABEL       = var.asset_tag_label
      EA_NAME               = var.release_ea_name
      ALERT_TIME_ZONE       = var.alert_time_zone
    }
  }

  depends_on = [aws_cloudwatch_log_group.forwarder, aws_iam_role_policy.forwarder]
}

resource "aws_sns_topic_subscription" "forwarder" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "lambda"
  endpoint  = aws_lambda_function.forwarder.arn
}

resource "aws_lambda_permission" "forwarder_from_sns" {
  statement_id  = "AllowAlertsTopic"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.forwarder.function_name
  principal     = "sns.amazonaws.com"
  source_arn    = aws_sns_topic.alerts.arn
}

# --- Health notifier (the forwarder's watchdog): its own topic, role and function, the same code. It shares SES and
# the package with the forwarder, so an SES outage silences both; that shows only in the console. ---

resource "aws_sns_topic" "forwarder_health" {
  #checkov:skip=CKV_AWS_26:CloudWatch alarms can't publish to a topic encrypted with the AWS-managed SNS key; alarm text holds no secret.
  name = "${local.app}-forwarder-health"
}

resource "aws_cloudwatch_log_group" "health_notifier" {
  #checkov:skip=CKV_AWS_338:90 days by default (alerting_log_retention_days).
  #checkov:skip=CKV_AWS_158:Holds alarm names and subjects only; the AWS-owned key is enough.
  name              = "/aws/lambda/${local.app}-health-notifier"
  retention_in_days = var.alerting_log_retention_days
}

resource "aws_iam_role" "health_notifier" {
  name                 = "${local.app}-health-notifier"
  description          = "Lets the ${local.app} health notifier write its own log and email the forwarder's health alarms by SES from ${local.alert_sender} to the alert recipient only. Separate from the forwarder's role on purpose."
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = var.permissions_boundary_arn
}

data "aws_iam_policy_document" "health_notifier" {
  source_policy_documents = [data.aws_iam_policy_document.send_alerts.json]
  statement {
    sid       = "OwnLog"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.health_notifier.arn}:*"]
  }
}

resource "aws_iam_role_policy" "health_notifier" {
  name   = "notify-forwarder-health"
  role   = aws_iam_role.health_notifier.id
  policy = data.aws_iam_policy_document.health_notifier.json
}

resource "aws_lambda_function" "health_notifier" {
  #checkov:skip=CKV_AWS_50:Invoked only by the forwarder's health alarms.
  #checkov:skip=CKV_AWS_272:No Lambda code-signing profile is configured.
  #checkov:skip=CKV_AWS_173:The environment holds addresses, names and a log group; no secret.
  #checkov:skip=CKV_AWS_117:Calls only the SES public endpoint.
  #checkov:skip=CKV_AWS_116:It is the last link in the alert path; a DLQ would hold events nobody reads.
  #checkov:skip=CKV_AWS_115:Concurrency is bounded by alarm volume.
  function_name    = "${local.app}-health-notifier"
  description      = "Watchdog for ${local.app}-alarm-forwarder: emails ${local.alert_recipient} by SES if the forwarder errors, is throttled, or dead-letters an alarm."
  role             = aws_iam_role.health_notifier.arn
  handler          = local.forwarder_handler
  runtime          = "python3.13"
  architectures    = ["arm64"]
  timeout          = 30
  memory_size      = 128
  filename         = data.archive_file.code.output_path
  source_code_hash = data.archive_file.code.output_base64sha256

  environment {
    variables = {
      PROJECT           = local.app
      ALERT_SENDER      = local.alert_sender
      ALERT_RECIPIENT   = local.alert_recipient
      CONFIGURATION_SET = aws_sesv2_configuration_set.alerts.configuration_set_name
      LOG_GROUP         = aws_cloudwatch_log_group.forwarder.name
      REPO_URL          = var.repo_url
      ALERT_TIME_ZONE   = var.alert_time_zone
    }
  }

  depends_on = [aws_cloudwatch_log_group.health_notifier, aws_iam_role_policy.health_notifier]
}

resource "aws_sns_topic_subscription" "health_notifier" {
  topic_arn = aws_sns_topic.forwarder_health.arn
  protocol  = "lambda"
  endpoint  = aws_lambda_function.health_notifier.arn
}

resource "aws_lambda_permission" "health_notifier_from_sns" {
  statement_id  = "AllowForwarderHealthTopic"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.health_notifier.function_name
  principal     = "sns.amazonaws.com"
  source_arn    = aws_sns_topic.forwarder_health.arn
}
