# ABOUTME: Input variables for the alert path and alarms (alerting.tf, alarms.tf). Defaults are the safe values:
# ABOUTME: the "has not run" alarm keeps its actions off until a real run has reported.

variable "alerting_log_retention_days" {
  type        = number
  description = "Days to keep the alarm forwarder's and health notifier's logs."
  default     = 90
}

variable "release_not_run_actions_enabled" {
  type        = bool
  description = "Turns on email for the shared-ipad-release-not-run alarm. Off until the schedule is on and one live run (writes on) has reported LiveRunCompleted, or turning it on emails a false alarm."
  default     = false
}

variable "alert_sender" {
  type        = string
  description = "From address of every alert email, for example alerts@example.org. It must be in the verified SES identity named by ses_identity."

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[a-z]{2,}$", var.alert_sender))
    error_message = "alert_sender must be one email address."
  }
}

variable "alert_recipient" {
  type        = string
  description = "The one address alert emails go to (a group mailbox the people who handle held iPads read), for example ipad-alerts@example.org. The SES grant allows no other recipient."

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[a-z]{2,}$", var.alert_recipient))
    error_message = "alert_recipient must be one email address."
  }
}

variable "ses_events_recipient" {
  type        = string
  description = "Address that gets SES bounce, complaint and reject notices for the alert mail, by SNS email subscription. Use a different mailbox from alert_recipient, so a broken alerts mailbox can't swallow its own delivery notices."

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[a-z]{2,}$", var.ses_events_recipient))
    error_message = "ses_events_recipient must be one email address."
  }

  validation {
    condition     = lower(var.ses_events_recipient) != lower(var.alert_recipient)
    error_message = "ses_events_recipient must differ from alert_recipient."
  }
}

variable "ses_identity" {
  type        = string
  description = "The verified SES identity the alerts are sent through: a domain (example.org) or the sender's address. This root only names it in IAM; verify it in SES yourself."

  validation {
    condition     = length(trimspace(var.ses_identity)) > 0
    error_message = "ses_identity must be set."
  }
}

variable "asset_tag_label" {
  type        = string
  description = "Label for the Jamf asset tag (general.assetTag) in alert subjects and rows, for example \"Asset Tag\" or your own name for it."
  default     = "Asset Tag"

  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9 #._-]{0,39}$", var.asset_tag_label))
    error_message = "asset_tag_label must be 1 to 40 letters, digits, spaces or #._- and start with a letter or digit."
  }
}

variable "alert_time_zone" {
  type        = string
  description = "IANA time zone for the times in alert emails (each is also given in UTC) and for the release schedule, for example America/Chicago."
  default     = "America/Los_Angeles"

  validation {
    condition     = can(regex("^[A-Za-z][A-Za-z0-9_+-]{0,30}(/[A-Za-z0-9_+-]{1,30}){0,2}$", var.alert_time_zone))
    error_message = "alert_time_zone must be an IANA time zone name such as America/Chicago."
  }
}
