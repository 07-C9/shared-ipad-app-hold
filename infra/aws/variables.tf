# ABOUTME: Input variables for the Shared iPad release resources. Defaults are the safe values: schedules off and
# ABOUTME: writes off. Nothing here is a secret; the Jamf client secret is written to Secrets Manager by a person.
variable "aws_region" {
  description = "AWS region for every resource in this root, for example us-east-1. The provider and the ARNs this root builds (SES identity, KMS key policy) use it."
  type        = string

  validation {
    condition     = can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]$", var.aws_region))
    error_message = "aws_region must be an AWS region name such as us-east-1."
  }
}

variable "permissions_boundary_arn" {
  description = "ARN of an IAM permissions boundary to put on every role this root creates, or null for none. Set it if your account requires one."
  type        = string
  default     = null
}

variable "extra_tags" {
  description = "Tags added to every resource on top of application and managed-by (for example owner or cost-center)."
  type        = map(string)
  default     = {}
}

variable "repo_url" {
  description = "Link to this code, shown in the footer of every alert email."
  type        = string
  default     = "https://github.com/example/shared-ipad-app-hold"

  validation {
    condition     = can(regex("^https://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~/-]*)?$", var.repo_url))
    error_message = "repo_url must be an https URL with no query string."
  }
}

variable "schedules_enabled" {
  description = "Turns the release job's 5-minute schedule on. Off until the canary has passed (README, Rollout)."
  type        = bool
  default     = false
}

variable "writes_enabled" {
  description = "The Shared iPad release job's WRITES_ENABLED. Off means every run is a preview that reads Jamf and changes nothing."
  type        = bool
  default     = false
}

variable "jamf_url" {
  description = "Jamf Pro base URL the release job calls and the alert emails link to, for example https://yourorg.jamfcloud.com (no trailing slash)."
  type        = string

  validation {
    condition     = can(regex("^https://[a-z0-9.-]+(:[0-9]+)?$", var.jamf_url))
    error_message = "jamf_url must be an https URL with no path and no trailing slash."
  }
}

variable "hold_group_id" {
  description = "Jamf id of the smart mobile device group of held Shared iPads (the group the auto-install apps exclude and the release job reads)."
  type        = string

  validation {
    condition     = can(regex("^[1-9][0-9]*$", var.hold_group_id))
    error_message = "hold_group_id must be a positive whole number."
  }
}

variable "release_ea_name" {
  description = "Name of the mobile device extension attribute the release job sets to Released."
  type        = string
  default     = "Shared iPad App Release"

  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9 #._()-]{0,99}$", var.release_ea_name))
    error_message = "release_ea_name must be 1 to 100 letters, digits, spaces or #._()- and start with a letter or digit, so the alert emails can name it."
  }
}

variable "release_ea_id" {
  description = "Jamf id of the release extension attribute. The job refuses to run when the attribute named release_ea_name has a different id, so a renamed or recreated attribute stops it instead of writing elsewhere."
  type        = string

  validation {
    condition     = can(regex("^[1-9][0-9]*$", var.release_ea_id))
    error_message = "release_ea_id must be a Jamf extension attribute id (digits)."
  }
}

variable "release_after_minutes" {
  description = "Minimum minutes between a held iPad's accepted enrollment and its release. The job also waits until Jamf shows the iPad's setup finished (a completed DeviceConfigured command) at least 5 minutes earlier; see the README, How the release decides."
  type        = number
  default     = 10

  validation {
    condition     = var.release_after_minutes >= 1 && floor(var.release_after_minutes) == var.release_after_minutes
    error_message = "release_after_minutes must be a whole number of at least 1."
  }
}

variable "overdue_after_minutes" {
  description = "A held iPad still in the hold group this many minutes after its last enrollment counts as overdue (metric Overdue) and alarms: it has no auto-install apps. Must be greater than release_after_minutes."
  type        = number
  default     = 30

  validation {
    condition     = var.overdue_after_minutes >= 1 && floor(var.overdue_after_minutes) == var.overdue_after_minutes
    error_message = "overdue_after_minutes must be a whole number of at least 1."
  }

  validation {
    condition     = var.overdue_after_minutes > var.release_after_minutes
    error_message = "overdue_after_minutes must be greater than release_after_minutes."
  }
}

variable "max_releases_per_run" {
  description = "Most release writes Jamf takes in one run of the release job, iPads with the fewest earlier sends first, then oldest; writes Jamf refuses don't count (a run stops after twice this many refusals), and the rest wait for a later run (MAX_RELEASES_PER_RUN)."
  type        = number
  default     = 10

  validation {
    condition     = var.max_releases_per_run >= 1 && floor(var.max_releases_per_run) == var.max_releases_per_run
    error_message = "max_releases_per_run must be a whole number of at least 1."
  }

  validation {
    condition     = var.max_releases_per_run <= 10
    error_message = "max_releases_per_run must be at most 10, the release job's limit on unanswered calls per run (MAX_UNANSWERED_SENDS in release.py)."
  }
}

variable "log_retention_days" {
  description = "Log retention for every function."
  type        = number
  default     = 90
}
