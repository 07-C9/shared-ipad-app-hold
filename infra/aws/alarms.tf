# ABOUTME: CloudWatch alarms for the shared-ipad-release job and the alert forwarder. Each name after the app prefix is
# ABOUTME: a key in alerting/forwarder.py ALARMS, which gives the email its plain-language lines; a test checks both.

locals {
  # The job's embedded-metric-format line: namespace and dimension as the release handler prints them.
  release_metrics_namespace = "jamf-automations"
  release_metrics_dimensions = {
    Job = "shared-ipad-release"
  }
}

# --- Lambda health for the release function ---

resource "aws_cloudwatch_metric_alarm" "release_errors" {
  alarm_name          = "${local.app}-shared-ipad-release-errors"
  alarm_description   = "A shared-ipad-release run failed with a Lambda error. Held iPads wait; the next scheduled run is the retry."
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    FunctionName = aws_lambda_function.release.function_name
  }

  alarm_actions = [aws_sns_topic.alerts.arn]
  ok_actions    = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "release_throttles" {
  alarm_name          = "${local.app}-shared-ipad-release-throttles"
  alarm_description   = "Lambda throttled a shared-ipad-release run (reserved concurrency 1 was in use), so that run did not happen."
  namespace           = "AWS/Lambda"
  metric_name         = "Throttles"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    FunctionName = aws_lambda_function.release.function_name
  }

  alarm_actions = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "release_duration" {
  alarm_name          = "${local.app}-shared-ipad-release-duration"
  alarm_description   = "A shared-ipad-release run took more than 80 percent of the function timeout (${aws_lambda_function.release.timeout} s)."
  namespace           = "AWS/Lambda"
  metric_name         = "Duration"
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = aws_lambda_function.release.timeout * 1000 * 0.8
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    FunctionName = aws_lambda_function.release.function_name
  }

  alarm_actions = [aws_sns_topic.alerts.arn]
}

# --- The job's own counts ---

resource "aws_cloudwatch_metric_alarm" "release_failed" {
  alarm_name          = "${local.app}-shared-ipad-release-failed"
  alarm_description   = "Jamf refused the release job's write of the ${var.release_ea_name} extension attribute on one or more held iPads, or the request never reached Jamf (metric Failed). A slow reply is not counted here; the overdue alarm covers it. Each failure is a release_failed log line naming the iPad's Jamf id."
  namespace           = local.release_metrics_namespace
  metric_name         = "Failed"
  dimensions          = local.release_metrics_dimensions
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "ignore"

  alarm_actions = [aws_sns_topic.alerts.arn]
  ok_actions    = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "release_overdue" {
  alarm_name          = "${local.app}-shared-ipad-release-overdue"
  alarm_description   = "A Shared iPad the release job is not waiting on is still in the hold group ${var.overdue_after_minutes}+ minutes after its last enrollment, so it has no auto-install apps. One waiting for its enrollment or its setup to finish is not counted here; the needs-person alarm covers it. Metric Overdue, log events overdue (Jamf id, serial number, ${var.asset_tag_label}) and overdue_status; see the README, Alerts."
  namespace           = local.release_metrics_namespace
  metric_name         = "Overdue"
  dimensions          = local.release_metrics_dimensions
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "ignore"

  # No OK action: a cleared overdue needs no one to act, so it sends no RECOVERED mail.
  alarm_actions = [aws_sns_topic.alerts.arn]
}

# The overdue alarm emails once and stays on while any iPad is overdue, so an iPad whose status turns into one
# that needs a person (release.py NEEDS_PERSON) after that email would reach no one, and an iPad that needs a
# person without being overdue (waiting too long for its enrollment or setup, released during setup, short of
# apps) is never in the Overdue count. This one goes off when any iPad needs a person; its email lists those
# iPads first.
resource "aws_cloudwatch_metric_alarm" "release_needs_person" {
  alarm_name          = "${local.app}-shared-ipad-release-needs-person"
  alarm_description   = "A Shared iPad needs a person: a status the release job cannot finish on its own (overdue, waiting with no finished enrollment or setup, unreadable history, released during setup, or apps missing). Metric NeedsPerson, log events needs_person and overdue_status; see the README, Alerts."
  namespace           = local.release_metrics_namespace
  metric_name         = "NeedsPerson"
  dimensions          = local.release_metrics_dimensions
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "ignore"

  # No OK action, as the overdue alarm: a cleared alarm needs no one to act.
  alarm_actions = [aws_sns_topic.alerts.arn]
}

# "Has not run": the schedule runs every 5 minutes, so three empty 5-minute periods in a row means 15 minutes with no
# completed run. Actions stay off (var.release_not_run_actions_enabled) until the schedule is on and a real
# LiveRunCompleted data point exists, or turning them on emails a false alarm. Turned on in the tfvars once the first live run has reported.
resource "aws_cloudwatch_metric_alarm" "release_not_run" {
  #checkov:skip=CKV_AWS_319:Actions follow var.release_not_run_actions_enabled, so a switched-off job does not page as not running.
  alarm_name          = "${local.app}-shared-ipad-release-not-run"
  alarm_description   = "The shared-ipad-release job has not completed a run (metric LiveRunCompleted, live runs only) in the last 15 minutes."
  namespace           = local.release_metrics_namespace
  metric_name         = "LiveRunCompleted"
  dimensions          = local.release_metrics_dimensions
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 3
  datapoints_to_alarm = 3
  threshold           = 1
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "breaching"
  actions_enabled     = var.release_not_run_actions_enabled

  alarm_actions = [aws_sns_topic.alerts.arn]
  ok_actions    = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "release_schedule_dlq_depth" {
  alarm_name          = "${local.app}-shared-ipad-release-schedule-dlq-depth"
  alarm_description   = "EventBridge Scheduler could not start a shared-ipad-release run; the message in ${aws_sqs_queue.schedule_dlq.name} names the error."
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    QueueName = aws_sqs_queue.schedule_dlq.name
  }

  alarm_actions = [aws_sns_topic.alerts.arn]
}

# --- Forwarder health, to its own topic and the health notifier ---

resource "aws_cloudwatch_metric_alarm" "forwarder_errors" {
  alarm_name          = "${local.app}-forwarder-errors"
  alarm_description   = "The alarm forwarder failed, so an alarm may not have reached the alert recipient. Failed deliveries retry twice, then land in ${aws_sqs_queue.forwarder_dlq.name}."
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    FunctionName = aws_lambda_function.forwarder.function_name
  }

  alarm_actions = [aws_sns_topic.forwarder_health.arn]
}

resource "aws_cloudwatch_metric_alarm" "forwarder_throttles" {
  alarm_name          = "${local.app}-forwarder-throttles"
  alarm_description   = "The alarm forwarder was throttled, so an alarm may be delayed or lost."
  namespace           = "AWS/Lambda"
  metric_name         = "Throttles"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    FunctionName = aws_lambda_function.forwarder.function_name
  }

  alarm_actions = [aws_sns_topic.forwarder_health.arn]
}

resource "aws_cloudwatch_metric_alarm" "forwarder_dlq_depth" {
  alarm_name          = "${local.app}-forwarder-dlq-depth"
  alarm_description   = "An alarm could not be emailed after retries and sits in ${aws_sqs_queue.forwarder_dlq.name}."
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    QueueName = aws_sqs_queue.forwarder_dlq.name
  }

  alarm_actions = [aws_sns_topic.forwarder_health.arn]
}
