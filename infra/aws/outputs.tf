# ABOUTME: Values people and other files need: the release function and log group names, its schedule and
# ABOUTME: dead-letter queue, and the secret a person writes the Jamf client into. No secret values.
output "release_function_name" {
  description = "The Shared iPad release function; previews and the canary invoke it."
  value       = aws_lambda_function.release.function_name
}

output "release_log_group_name" {
  description = "The release function's log group."
  value       = aws_cloudwatch_log_group.release.name
}

output "release_schedule_name" {
  description = "The release function's 5-minute schedule, in the schedule group below."
  value       = aws_scheduler_schedule.release.name
}

output "schedule_group_name" {
  description = "The app's EventBridge Scheduler group."
  value       = aws_scheduler_schedule_group.this.name
}

output "schedule_dlq_name" {
  description = "Queue for invocations the scheduler could not deliver."
  value       = aws_sqs_queue.schedule_dlq.name
}

output "release_jamf_secret_name" {
  description = "Secret a person fills with JSON client_id, client_secret before the first run."
  value       = aws_secretsmanager_secret.release_jamf.name
}
